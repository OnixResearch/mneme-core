//! `#75` Opt-in spaced-repetition retrievability scoring and advisory review scheduling.
//!
//! All models are strictly **opt-in** (default-off via [`RetrievabilityMode::Disabled`]),
//! **read-only**, and **advisory** — they never mutate workspace state or bypass
//! retention suppression, erasure, or custody barriers.
//!
//! All arithmetic uses exact fixed-point integer scaling (`ppm` in `0..=1_000_000`
//! and milli-units in `i64`/`u64` with `i128`/`u128` intermediates) with zero
//! floating-point operations, guaranteeing deterministic cross-platform replay and
//! provable monotonicity (`R(t1) >= R(t2)` for `t1 <= t2`).

/// Parts-per-million denominator representing `1.000000` retrievability / probability.
pub const PPM_SCALE: u64 = 1_000_000;
/// Milli-unit denominator representing `1.000`.
pub const MILLI_SCALE: u64 = 1_000;
/// Default desired recall probability for optimal interval scheduling (`90.0%`).
pub const DEFAULT_TARGET_RETRIEVABILITY_PPM: u64 = 900_000;
/// Default recency baseline half-life in hours (`72` hours = 3 days).
pub const DEFAULT_RECENCY_HALF_LIFE_HOURS: u64 = 72;
/// Minimum scheduled review interval in hours.
pub const MIN_INTERVAL_HOURS: u64 = 1;
/// Maximum scheduled review interval in hours (`10` years).
pub const MAX_INTERVAL_HOURS: u64 = 87_600;
/// Minimum item stability in milli-hours (`1.000` hour).
pub const MIN_STABILITY_MILLI_HOURS: u64 = 1_000;
/// Maximum item stability in milli-hours (`10` years in milli-hours).
pub const MAX_STABILITY_MILLI_HOURS: u64 = 87_600_000;
/// Minimum item difficulty in milli-units (`1.000`).
pub const MIN_DIFFICULTY_MILLI: u64 = 1_000;
/// Maximum item difficulty in milli-units (`10.000`).
pub const MAX_DIFFICULTY_MILLI: u64 = 10_000;
/// Neutral difficulty center in milli-units (`5.000`).
pub const NEUTRAL_DIFFICULTY_MILLI: u64 = 5_000;
/// Neutral chance ranking accuracy (`50.0%`) when a fixture has no positive/negative pairs.
pub const NEUTRAL_RANKING_ACCURACY_PPM: u64 = 500_000;

const PPM_SCALE_U128: u128 = 1_000_000;
const NANO_SCALE_U128: u128 = 1_000_000_000;
const MILLI_SCALE_U128: u128 = 1_000;
/// Floor approximation of `ln(2) * 1_000_000` (`693_147 < 693_147.18056`),
/// ensuring `exp(rem / 1e6) < 2` for every remainder `< LN2_MICRO` and thus
/// exact monotonicity across bit-shift halving boundaries.
const LN2_MICRO_U128: u128 = 693_147;
const MAX_EXP_HALVINGS: u128 = 20;
const EXP_TAYLOR_TERMS: u128 = 8;
const LOG_SERIES_TERMS: u128 = 12;
const LOG_LOSS_EPSILON_PPM: u64 = 1_000;
const HALF_PPM_U128: u128 = 500_000;

// FSRS-inspired fixed-point parameters.
const FSRS_POWER_LAW_FACTOR: u128 = 9;
const FSRS_INIT_STABILITY_AGAIN_MH: u64 = 12_000;
const FSRS_INIT_STABILITY_HARD_MH: u64 = 36_000;
const FSRS_INIT_STABILITY_GOOD_MH: u64 = 72_000;
const FSRS_INIT_STABILITY_EASY_MH: u64 = 168_000;
const FSRS_INIT_DIFFICULTY_AGAIN: u64 = 7_500;
const FSRS_INIT_DIFFICULTY_HARD: u64 = 6_200;
const FSRS_INIT_DIFFICULTY_GOOD: u64 = 5_000;
const FSRS_INIT_DIFFICULTY_EASY: u64 = 3_500;
const FSRS_DIFFICULTY_DELTA_AGAIN: i64 = 1_200;
const FSRS_DIFFICULTY_DELTA_HARD: i64 = 500;
const FSRS_DIFFICULTY_DELTA_GOOD: i64 = 0;
const FSRS_DIFFICULTY_DELTA_EASY: i64 = -800;
const FSRS_DIFFICULTY_REVERSION_WEIGHT: u64 = 9;
const FSRS_DIFFICULTY_REVERSION_DENOM: u64 = 10;
const FSRS_DIFFICULTY_COMPLEMENT_BASE: u128 = 11_000;
const FSRS_LAPSE_RETENTION_MILLI: u128 = 350;
const FSRS_DIFFICULTY_SCALE: u128 = 10_000;
const FSRS_SPACING_GAIN_SCALE: u128 = 4_000;
const FSRS_STABILITY_DAMPING_SLOPE: u128 = 15;
const FSRS_GROWTH_NORM_DENOM: u128 = 6_000;
const FSRS_RATING_BONUS_HARD: u128 = 650;
const FSRS_RATING_BONUS_GOOD: u128 = 1_000;
const FSRS_RATING_BONUS_EASY: u128 = 1_400;

// RWKV-inspired fixed-point recurrent `wkv` state parameters.
/// Fast channel decay rate (`~24` hour half-life: `693_147 / 24 = 28_881` micro/hour).
const RWKV_DEFAULT_FAST_DECAY_MICRO: u64 = 28_881;
/// Slow channel decay rate (`~336` hour / 14-day half-life: `693_147 / 336 = 2_063` micro/hour).
const RWKV_DEFAULT_SLOW_DECAY_MICRO: u64 = 2_063;
/// Token-shift mixing weight `mu` in milli-units (`0.700` current, `0.300` previous).
const RWKV_TOKEN_SHIFT_MU_MILLI: i64 = 700;
const RWKV_TOKEN_SHIFT_COMP_MILLI: i64 = 300;
const RWKV_PRIOR_DENOM: u128 = 1_000;
const RWKV_BASE_KEY_WEIGHT: u128 = 1_000;
const RWKV_LAPSE_KEY_BONUS: u128 = 1_200;
const RWKV_GAP_KEY_SCALE: u128 = 120;
const RWKV_VALUE_AGAIN: i64 = -900;
const RWKV_VALUE_HARD: i64 = 350;
const RWKV_VALUE_GOOD: i64 = 850;
const RWKV_VALUE_EASY: i64 = 1_250;
const RWKV_FAST_BASE_STABILITY_MH: u64 = 36_000;
const RWKV_SLOW_BASE_STABILITY_MH: u64 = 120_000;
const RWKV_STREAK_BONUS_PER_STEP_MH: u64 = 48_000;
const RWKV_MAX_STREAK_STEPS: u32 = 16;
const RWKV_ALPHA_SLOW_BASE_PPM: u64 = 250_000;
const RWKV_ALPHA_SLOW_MAX_PPM: u64 = 900_000;
const RWKV_ALPHA_SLOW_MIN_PPM: u64 = 100_000;
const RWKV_CONSOLIDATION_SHIFT_SCALE: i128 = 400;
const RWKV_READOUT_CLAMP_LOW: i64 = -1_000;
const RWKV_READOUT_CLAMP_HIGH: i64 = 1_500;
const RWKV_DIFFICULTY_READOUT_SCALE: i64 = 3;
const RWKV_LAPSE_PENALTY_DENOM_STEP: u64 = 600;
const RWKV_STABILITY_READOUT_OFFSET: i128 = 1_200;
const RWKV_STABILITY_READOUT_DIV: u128 = 1_000;
const RWKV_GAP_SPACED_RECALL_SCALE: u64 = 250;
const RWKV_MAX_GAP_BOOST_MH: u64 = 240_000;

const RATING_ORDINAL_AGAIN: u64 = 1;
const RATING_ORDINAL_HARD: u64 = 2;
const RATING_ORDINAL_GOOD: u64 = 3;
const RATING_ORDINAL_EASY: u64 = 4;
const PAIR_CONCORDANT_WEIGHT: u128 = 2;
const PAIR_TIED_WEIGHT: u128 = 1;
const TARGET_PPM_CLAMP_MIN: u64 = 1_000;
const TARGET_PPM_CLAMP_MAX: u64 = 999_000;

/// Supported fixed-point spaced-repetition retrievability models.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RetrievabilityModelKind {
    Recency,
    Fsrs,
    Rwkv,
}

impl RetrievabilityModelKind {
    /// Stable lowercase identifier for reports and diagnostics.
    pub const fn name(self) -> &'static str {
        match self {
            RetrievabilityModelKind::Recency => "recency",
            RetrievabilityModelKind::Fsrs => "fsrs",
            RetrievabilityModelKind::Rwkv => "rwkv",
        }
    }
}

/// Opt-in activation policy for spaced-repetition retrievability scoring.
///
/// Defaults to [`RetrievabilityMode::Disabled`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RetrievabilityMode {
    #[default]
    Disabled,
    Enabled(RetrievabilityModelKind),
}

/// Configuration for opt-in advisory retrievability scoring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrievabilityConfig {
    pub mode: RetrievabilityMode,
    /// Target recall probability in ppm (`1_000..=999_000`) used for interval scheduling.
    pub target_retrievability_ppm: u64,
    /// Parameters for [`RecencyBaseline`].
    pub recency: RecencyBaseline,
    /// Parameters for [`FsrsBaseline`].
    pub fsrs: FsrsBaseline,
    /// Parameters for [`RwkvRecurrentPredictor`].
    pub rwkv: RwkvRecurrentPredictor,
}

impl Default for RetrievabilityConfig {
    fn default() -> Self {
        Self {
            mode: RetrievabilityMode::Disabled,
            target_retrievability_ppm: DEFAULT_TARGET_RETRIEVABILITY_PPM,
            recency: RecencyBaseline::default(),
            fsrs: FsrsBaseline::default(),
            rwkv: RwkvRecurrentPredictor::default(),
        }
    }
}

impl RetrievabilityConfig {
    /// Construct an opt-in configuration enabled with `model`.
    pub const fn enabled(model: RetrievabilityModelKind) -> Self {
        Self {
            mode: RetrievabilityMode::Enabled(model),
            target_retrievability_ppm: DEFAULT_TARGET_RETRIEVABILITY_PPM,
            recency: RecencyBaseline::new(DEFAULT_RECENCY_HALF_LIFE_HOURS),
            fsrs: FsrsBaseline::new(),
            rwkv: RwkvRecurrentPredictor::new(),
        }
    }
}

/// Binary recall outcome observed during a review event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallOutcome {
    Forgotten,
    Recalled,
}

/// Four-grade spaced-repetition review rating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReviewRating {
    Again,
    Hard,
    Good,
    Easy,
}

impl ReviewRating {
    /// Whether this rating represents a successful recall or a lapse.
    pub const fn outcome(self) -> RecallOutcome {
        match self {
            ReviewRating::Again => RecallOutcome::Forgotten,
            ReviewRating::Hard | ReviewRating::Good | ReviewRating::Easy => RecallOutcome::Recalled,
        }
    }

    /// Stable 1-based ordinal rating (`Again = 1`, `Hard = 2`, `Good = 3`, `Easy = 4`).
    pub const fn ordinal(self) -> u64 {
        match self {
            ReviewRating::Again => RATING_ORDINAL_AGAIN,
            ReviewRating::Hard => RATING_ORDINAL_HARD,
            ReviewRating::Good => RATING_ORDINAL_GOOD,
            ReviewRating::Easy => RATING_ORDINAL_EASY,
        }
    }
}

/// One historical review event: elapsed time since the previous review and observed rating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewEvent {
    pub elapsed_hours: u64,
    pub rating: ReviewRating,
}

impl ReviewEvent {
    /// Construct a review event.
    pub const fn new(elapsed_hours: u64, rating: ReviewRating) -> Self {
        Self {
            elapsed_hours,
            rating,
        }
    }
}

/// Chronological review history for one canonical record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewSequence {
    pub record_id: mneme_core::RecordId,
    pub events: Vec<ReviewEvent>,
}

/// Exact fixed-point prediction emitted by a retrievability model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrievabilityPrediction {
    /// Predicted recall probability in `0..=1_000_000` ppm.
    pub retrievability_ppm: u64,
    /// Recommended next review interval in hours (`1..=MAX_INTERVAL_HOURS`).
    pub next_interval_hours: u64,
    /// Estimated memory stability in milli-hours.
    pub stability_milli_hours: u64,
    /// Estimated item difficulty in milli-units (`1_000..=10_000`).
    pub difficulty_milli: u64,
}

/// Custody visibility status checked before emitting any salience hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyDisposition {
    Eligible,
    Suppressed,
}

/// Marker proving a [`SalienceHint`] is strictly read-only and advisory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvisoryTag {
    ReadOnlyAdvisory,
}

/// Opt-in, read-only advisory salience hint for retention/review prioritization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SalienceHint {
    pub record_id: mneme_core::RecordId,
    pub model: RetrievabilityModelKind,
    pub retrievability_ppm: u64,
    /// Complement urgency `1_000_000 - retrievability_ppm` (higher means closer to forgetting).
    pub review_urgency_ppm: u64,
    pub next_interval_hours: u64,
    pub stability_milli_hours: u64,
    pub difficulty_milli: u64,
    pub advisory: AdvisoryTag,
}

/// Deterministic exponential-style integer decay baseline based purely on elapsed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecencyBaseline {
    pub half_life_hours: u64,
}

impl Default for RecencyBaseline {
    fn default() -> Self {
        Self::new(DEFAULT_RECENCY_HALF_LIFE_HOURS)
    }
}

impl RecencyBaseline {
    /// Construct a recency baseline with a bounded half-life (clamped to at least 1 hour).
    pub const fn new(half_life_hours: u64) -> Self {
        let bounded = if half_life_hours == 0 {
            MIN_INTERVAL_HOURS
        } else {
            half_life_hours
        };
        Self {
            half_life_hours: bounded,
        }
    }

    /// Predict retrievability in ppm (`0..=1_000_000`) after `elapsed_hours`.
    pub fn retrievability_ppm(&self, elapsed_hours: u64) -> u64 {
        let half_life = u128::from(self.half_life_hours.max(MIN_INTERVAL_HOURS));
        let exponent_micro = u128::from(elapsed_hours).saturating_mul(LN2_MICRO_U128) / half_life;
        exp_neg_micro(exponent_micro)
    }

    /// Compute optimal review interval in hours for `target_retrievability_ppm`.
    pub fn next_interval_hours(&self, target_retrievability_ppm: u64) -> u64 {
        let clamped_target =
            target_retrievability_ppm.clamp(TARGET_PPM_CLAMP_MIN, TARGET_PPM_CLAMP_MAX);
        let half_life = u128::from(self.half_life_hours.max(MIN_INTERVAL_HOURS));
        let neg_ln = u128::from(neg_ln_ppm(clamped_target));
        let hours = half_life.saturating_mul(neg_ln) / LN2_MICRO_U128;
        clamp_u128_to_interval(hours)
    }

    /// Produce a full fixed-point prediction at `elapsed_since_last_hours`.
    pub fn predict(
        &self,
        _events: &[ReviewEvent],
        elapsed_since_last_hours: u64,
        target_retrievability_ppm: u64,
    ) -> RetrievabilityPrediction {
        let half_life = self.half_life_hours.max(MIN_INTERVAL_HOURS);
        let stability_milli_hours = half_life
            .saturating_mul(MILLI_SCALE)
            .clamp(MIN_STABILITY_MILLI_HOURS, MAX_STABILITY_MILLI_HOURS);
        RetrievabilityPrediction {
            retrievability_ppm: self.retrievability_ppm(elapsed_since_last_hours),
            next_interval_hours: self.next_interval_hours(target_retrievability_ppm),
            stability_milli_hours,
            difficulty_milli: NEUTRAL_DIFFICULTY_MILLI,
        }
    }
}

/// FSRS-inspired internal stability and difficulty state in exact fixed-point integers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsrsState {
    pub stability_milli_hours: u64,
    pub difficulty_milli: u64,
    pub review_count: u32,
    pub lapse_count: u32,
}

impl Default for FsrsState {
    fn default() -> Self {
        Self {
            stability_milli_hours: FSRS_INIT_STABILITY_GOOD_MH,
            difficulty_milli: NEUTRAL_DIFFICULTY_MILLI,
            review_count: 0,
            lapse_count: 0,
        }
    }
}

/// FSRS-inspired power-law retrievability and stability/difficulty update model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsrsBaseline {
    _private: (),
}

impl FsrsBaseline {
    /// Construct an [`FsrsBaseline`] with canonical fixed-point parameters.
    pub const fn new() -> Self {
        Self { _private: () }
    }

    /// Exact power-law retrievability `R(t, S) = (1 + t / (9 * S))^(-1)` in ppm (`0..=1_000_000`).
    ///
    /// At `t = 0`, `R(0, S) = 1_000_000`. At `t = S`, `R(S, S) = 900_000`.
    pub fn retrievability_ppm(&self, elapsed_hours: u64, stability_milli_hours: u64) -> u64 {
        let stability = u128::from(stability_milli_hours.max(MIN_STABILITY_MILLI_HOURS));
        let t_milli = u128::from(elapsed_hours).saturating_mul(MILLI_SCALE_U128);
        let scaled_s = FSRS_POWER_LAW_FACTOR.saturating_mul(stability);
        let denom = scaled_s.saturating_add(t_milli);
        if denom == 0 {
            return 0;
        }
        let num = scaled_s.saturating_mul(PPM_SCALE_U128);
        clamp_u128_to_ppm(num / denom)
    }

    /// Update FSRS fixed-point state with one observed [`ReviewEvent`].
    pub fn step(&self, state: &FsrsState, event: ReviewEvent) -> FsrsState {
        if state.review_count == 0 {
            let (stability_milli_hours, difficulty_milli, lapse_count) = match event.rating {
                ReviewRating::Again => {
                    (FSRS_INIT_STABILITY_AGAIN_MH, FSRS_INIT_DIFFICULTY_AGAIN, 1)
                }
                ReviewRating::Hard => (FSRS_INIT_STABILITY_HARD_MH, FSRS_INIT_DIFFICULTY_HARD, 0),
                ReviewRating::Good => (FSRS_INIT_STABILITY_GOOD_MH, FSRS_INIT_DIFFICULTY_GOOD, 0),
                ReviewRating::Easy => (FSRS_INIT_STABILITY_EASY_MH, FSRS_INIT_DIFFICULTY_EASY, 0),
            };
            return FsrsState {
                stability_milli_hours,
                difficulty_milli,
                review_count: 1,
                lapse_count,
            };
        }

        let r_ppm =
            u128::from(self.retrievability_ppm(event.elapsed_hours, state.stability_milli_hours));
        let delta_d = match event.rating {
            ReviewRating::Again => FSRS_DIFFICULTY_DELTA_AGAIN,
            ReviewRating::Hard => FSRS_DIFFICULTY_DELTA_HARD,
            ReviewRating::Good => FSRS_DIFFICULTY_DELTA_GOOD,
            ReviewRating::Easy => FSRS_DIFFICULTY_DELTA_EASY,
        };
        let d_raw = i128::from(state.difficulty_milli)
            .saturating_add(i128::from(delta_d))
            .clamp(
                i128::from(MIN_DIFFICULTY_MILLI),
                i128::from(MAX_DIFFICULTY_MILLI),
            );
        let d_reverted = (d_raw
            .saturating_mul(i128::from(FSRS_DIFFICULTY_REVERSION_WEIGHT))
            .saturating_add(i128::from(NEUTRAL_DIFFICULTY_MILLI)))
            / i128::from(FSRS_DIFFICULTY_REVERSION_DENOM);
        let difficulty_milli = clamp_i128_to_difficulty(d_reverted);

        let prior_s = u128::from(state.stability_milli_hours.max(MIN_STABILITY_MILLI_HOURS));
        let diff_comp =
            FSRS_DIFFICULTY_COMPLEMENT_BASE.saturating_sub(u128::from(difficulty_milli));

        let next_s_u128 = match event.rating {
            ReviewRating::Again => {
                prior_s
                    .saturating_mul(diff_comp)
                    .saturating_mul(FSRS_LAPSE_RETENTION_MILLI)
                    / FSRS_DIFFICULTY_SCALE.saturating_mul(MILLI_SCALE_U128)
            }
            ReviewRating::Hard | ReviewRating::Good | ReviewRating::Easy => {
                let rating_bonus = match event.rating {
                    ReviewRating::Hard => FSRS_RATING_BONUS_HARD,
                    ReviewRating::Good => FSRS_RATING_BONUS_GOOD,
                    ReviewRating::Easy => FSRS_RATING_BONUS_EASY,
                    ReviewRating::Again => 0,
                };
                let forgetting_gap = PPM_SCALE_U128.saturating_sub(r_ppm);
                let spacing_factor = MILLI_SCALE_U128.saturating_add(
                    forgetting_gap.saturating_mul(FSRS_SPACING_GAIN_SCALE) / PPM_SCALE_U128,
                );
                let s_hours = prior_s / MILLI_SCALE_U128;
                let damping_denom = MILLI_SCALE_U128.saturating_add(
                    isqrt_u128(s_hours).saturating_mul(FSRS_STABILITY_DAMPING_SLOPE),
                );
                let damping_milli = PPM_SCALE_U128 / damping_denom.max(1);
                let gain_num = diff_comp
                    .saturating_mul(spacing_factor)
                    .saturating_mul(rating_bonus)
                    .saturating_mul(damping_milli);
                let gain_denom = FSRS_GROWTH_NORM_DENOM
                    .saturating_mul(MILLI_SCALE_U128)
                    .saturating_mul(MILLI_SCALE_U128);
                let gain_milli = gain_num / gain_denom;
                prior_s.saturating_mul(MILLI_SCALE_U128.saturating_add(gain_milli))
                    / MILLI_SCALE_U128
            }
        };

        let stability_milli_hours = clamp_u128_to_stability(next_s_u128);
        let lapse_count = match event.rating.outcome() {
            RecallOutcome::Forgotten => state.lapse_count.saturating_add(1),
            RecallOutcome::Recalled => state.lapse_count,
        };

        FsrsState {
            stability_milli_hours,
            difficulty_milli,
            review_count: state.review_count.saturating_add(1),
            lapse_count,
        }
    }

    /// Fold an entire chronological review history into its final [`FsrsState`].
    pub fn evaluate_history(&self, events: &[ReviewEvent]) -> FsrsState {
        let mut state = FsrsState::default();
        for &event in events {
            state = self.step(&state, event);
        }
        state
    }

    /// Closed-form inverse interval in hours solving `R(t, S) = target_retrievability_ppm`.
    pub fn next_interval_hours(
        &self,
        stability_milli_hours: u64,
        target_retrievability_ppm: u64,
    ) -> u64 {
        let target =
            u128::from(target_retrievability_ppm.clamp(TARGET_PPM_CLAMP_MIN, TARGET_PPM_CLAMP_MAX));
        let stability = u128::from(stability_milli_hours.max(MIN_STABILITY_MILLI_HOURS));
        let t_milli = FSRS_POWER_LAW_FACTOR
            .saturating_mul(stability)
            .saturating_mul(PPM_SCALE_U128.saturating_sub(target))
            / target;
        clamp_u128_to_interval(t_milli / MILLI_SCALE_U128)
    }

    /// Produce a full fixed-point prediction after `events` and `elapsed_since_last_hours`.
    pub fn predict(
        &self,
        events: &[ReviewEvent],
        elapsed_since_last_hours: u64,
        target_retrievability_ppm: u64,
    ) -> RetrievabilityPrediction {
        let state = self.evaluate_history(events);
        RetrievabilityPrediction {
            retrievability_ppm: self
                .retrievability_ppm(elapsed_since_last_hours, state.stability_milli_hours),
            next_interval_hours: self
                .next_interval_hours(state.stability_milli_hours, target_retrievability_ppm),
            stability_milli_hours: state.stability_milli_hours,
            difficulty_milli: state.difficulty_milli,
        }
    }
}

/// Recurrent `wkv` state for [`RwkvRecurrentPredictor`].
///
/// Updates in strict `O(1)` time per review event using dual-timescale
/// numerator/denominator decay accumulators and RWKV token-shift mixing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RwkvState {
    /// Fast-channel weighted key-value numerator (`wkv_num_fast`).
    pub wkv_num_fast: i128,
    /// Fast-channel weighted key denominator (`wkv_den_fast`).
    pub wkv_den_fast: u128,
    /// Slow-channel weighted key-value numerator (`wkv_num_slow`).
    pub wkv_num_slow: i128,
    /// Slow-channel weighted key denominator (`wkv_den_slow`).
    pub wkv_den_slow: u128,
    /// Previous review value for RWKV linear token-shift interpolation.
    pub prev_value_milli: i64,
    /// Previous elapsed gap (hours) for RWKV token-shift context.
    pub prev_elapsed_hours: u64,
    /// Consecutive successful recalls since the last lapse.
    pub recall_streak: u32,
    /// Total observed review events processed.
    pub review_count: u32,
    /// Total observed lapses (`ReviewRating::Again`).
    pub lapse_count: u32,
    /// Cumulative successful spacing evidence (milli-hours).
    pub spaced_recall_bonus_mh: u64,
}

/// RWKV-inspired deterministic linear-time recurrent spaced-repetition predictor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RwkvRecurrentPredictor {
    /// Fast-channel time-decay rate in micro-units per hour.
    pub fast_decay_micro_per_hour: u64,
    /// Slow-channel time-decay rate in micro-units per hour.
    pub slow_decay_micro_per_hour: u64,
}

impl Default for RwkvRecurrentPredictor {
    fn default() -> Self {
        Self::new()
    }
}

impl RwkvRecurrentPredictor {
    /// Construct an [`RwkvRecurrentPredictor`] with canonical dual-timescale decay constants.
    pub const fn new() -> Self {
        Self {
            fast_decay_micro_per_hour: RWKV_DEFAULT_FAST_DECAY_MICRO,
            slow_decay_micro_per_hour: RWKV_DEFAULT_SLOW_DECAY_MICRO,
        }
    }

    /// Advance the recurrent `wkv` state by one review event in strict `O(1)` time.
    pub fn step(&self, state: &RwkvState, event: ReviewEvent) -> RwkvState {
        let fast_decay_ppm = u128::from(exp_neg_micro(
            u128::from(event.elapsed_hours)
                .saturating_mul(u128::from(self.fast_decay_micro_per_hour)),
        ));
        let slow_decay_ppm = u128::from(exp_neg_micro(
            u128::from(event.elapsed_hours)
                .saturating_mul(u128::from(self.slow_decay_micro_per_hour)),
        ));

        let decayed_num_fast = scale_i128_by_ppm(state.wkv_num_fast, fast_decay_ppm);
        let decayed_den_fast = state.wkv_den_fast.saturating_mul(fast_decay_ppm) / PPM_SCALE_U128;
        let decayed_num_slow = scale_i128_by_ppm(state.wkv_num_slow, slow_decay_ppm);
        let decayed_den_slow = state.wkv_den_slow.saturating_mul(slow_decay_ppm) / PPM_SCALE_U128;

        let raw_value = match event.rating {
            ReviewRating::Again => RWKV_VALUE_AGAIN,
            ReviewRating::Hard => RWKV_VALUE_HARD,
            ReviewRating::Good => RWKV_VALUE_GOOD,
            ReviewRating::Easy => RWKV_VALUE_EASY,
        };
        let mixed_value = if state.review_count == 0 {
            raw_value
        } else {
            let cur = i128::from(raw_value).saturating_mul(i128::from(RWKV_TOKEN_SHIFT_MU_MILLI));
            let prev = i128::from(state.prev_value_milli)
                .saturating_mul(i128::from(RWKV_TOKEN_SHIFT_COMP_MILLI));
            clamp_i128_to_i64((cur.saturating_add(prev)) / i128::from(MILLI_SCALE))
        };

        let gap_sqrt = isqrt_u128(u128::from(event.elapsed_hours));
        let key_weight = match event.rating.outcome() {
            RecallOutcome::Forgotten => RWKV_BASE_KEY_WEIGHT
                .saturating_add(RWKV_LAPSE_KEY_BONUS)
                .saturating_add(gap_sqrt.saturating_mul(RWKV_GAP_KEY_SCALE)),
            RecallOutcome::Recalled => {
                RWKV_BASE_KEY_WEIGHT.saturating_add(gap_sqrt.saturating_mul(RWKV_GAP_KEY_SCALE))
            }
        };

        let next_num_fast = decayed_num_fast
            .saturating_add(i128::from(mixed_value).saturating_mul(key_weight as i128));
        let next_den_fast = decayed_den_fast.saturating_add(key_weight);
        let next_num_slow = decayed_num_slow
            .saturating_add(i128::from(raw_value).saturating_mul(key_weight as i128));
        let next_den_slow = decayed_den_slow.saturating_add(key_weight);

        let (recall_streak, lapse_count, spaced_recall_bonus_mh) = match event.rating.outcome() {
            RecallOutcome::Forgotten => (
                0,
                state.lapse_count.saturating_add(1),
                state.spaced_recall_bonus_mh / 2,
            ),
            RecallOutcome::Recalled => {
                let gap_add = event
                    .elapsed_hours
                    .saturating_mul(RWKV_GAP_SPACED_RECALL_SCALE);
                (
                    state.recall_streak.saturating_add(1),
                    state.lapse_count,
                    state
                        .spaced_recall_bonus_mh
                        .saturating_add(gap_add)
                        .min(RWKV_MAX_GAP_BOOST_MH),
                )
            }
        };

        RwkvState {
            wkv_num_fast: next_num_fast,
            wkv_den_fast: next_den_fast,
            wkv_num_slow: next_num_slow,
            wkv_den_slow: next_den_slow,
            prev_value_milli: raw_value,
            prev_elapsed_hours: event.elapsed_hours,
            recall_streak,
            review_count: state.review_count.saturating_add(1),
            lapse_count,
            spaced_recall_bonus_mh,
        }
    }

    /// Fold an entire chronological review history into its final [`RwkvState`] in `O(N)` time.
    pub fn evaluate_history(&self, events: &[ReviewEvent]) -> RwkvState {
        let mut state = RwkvState::default();
        for &event in events {
            state = self.step(&state, event);
        }
        state
    }

    /// Read out `(fast_stability_mh, slow_stability_mh, slow_weight_ppm, difficulty_milli)`
    /// from the current recurrent `wkv` state.
    fn readout_parameters(&self, state: &RwkvState) -> (u64, u64, u64, u64) {
        let fast_readout = wkv_readout_milli(state.wkv_num_fast, state.wkv_den_fast);
        let slow_readout = wkv_readout_milli(state.wkv_num_slow, state.wkv_den_slow);

        let lapse_divisor = MILLI_SCALE_U128.saturating_add(
            u128::from(state.lapse_count).saturating_mul(u128::from(RWKV_LAPSE_PENALTY_DENOM_STEP)),
        );
        let capped_streak = u64::from(state.recall_streak.min(RWKV_MAX_STREAK_STEPS));
        let streak_bonus_mh = capped_streak.saturating_mul(RWKV_STREAK_BONUS_PER_STEP_MH);

        let fast_scale = (i128::from(fast_readout)
            .saturating_add(RWKV_STABILITY_READOUT_OFFSET)
            .max(100)) as u128;
        let slow_scale = (i128::from(slow_readout)
            .saturating_add(RWKV_STABILITY_READOUT_OFFSET)
            .max(100)) as u128;

        let fast_raw = u128::from(RWKV_FAST_BASE_STABILITY_MH).saturating_mul(fast_scale)
            / RWKV_STABILITY_READOUT_DIV;
        let fast_stability_mh = clamp_u128_to_stability(
            fast_raw.saturating_mul(MILLI_SCALE_U128) / lapse_divisor.max(1),
        );

        let slow_base = u128::from(
            RWKV_SLOW_BASE_STABILITY_MH
                .saturating_add(streak_bonus_mh)
                .saturating_add(state.spaced_recall_bonus_mh),
        );
        let slow_raw = slow_base.saturating_mul(slow_scale) / RWKV_STABILITY_READOUT_DIV;
        let slow_stability_mh = clamp_u128_to_stability(
            slow_raw.saturating_mul(MILLI_SCALE_U128) / lapse_divisor.max(1),
        )
        .max(fast_stability_mh);

        let consolidation_shift =
            i128::from(slow_readout).saturating_mul(RWKV_CONSOLIDATION_SHIFT_SCALE);
        let slow_weight_raw = i128::from(RWKV_ALPHA_SLOW_BASE_PPM)
            .saturating_add(consolidation_shift)
            .clamp(
                i128::from(RWKV_ALPHA_SLOW_MIN_PPM),
                i128::from(RWKV_ALPHA_SLOW_MAX_PPM),
            );
        let slow_weight_ppm = slow_weight_raw as u64;

        let combined_readout =
            (i128::from(fast_readout).saturating_add(i128::from(slow_readout))) / 2;
        let difficulty_raw = i128::from(NEUTRAL_DIFFICULTY_MILLI).saturating_sub(
            combined_readout.saturating_mul(i128::from(RWKV_DIFFICULTY_READOUT_SCALE)),
        );
        let difficulty_milli = clamp_i128_to_difficulty(difficulty_raw);

        (
            fast_stability_mh,
            slow_stability_mh,
            slow_weight_ppm,
            difficulty_milli,
        )
    }

    /// Predict retrievability in ppm (`0..=1_000_000`) from `state` at `elapsed_since_last_hours`.
    ///
    /// Uses a convex mixture of the fast and slow RWKV decay channels, guaranteeing
    /// `R(0) == 1_000_000` and strict monotonicity `R(t1) >= R(t2)` for all `t1 <= t2`.
    pub fn retrievability_ppm(&self, state: &RwkvState, elapsed_since_last_hours: u64) -> u64 {
        let (fast_s_mh, slow_s_mh, slow_weight_ppm, _) = self.readout_parameters(state);
        let fast_weight_ppm = PPM_SCALE.saturating_sub(slow_weight_ppm);
        let t_micro = u128::from(elapsed_since_last_hours).saturating_mul(PPM_SCALE_U128);
        let fast_exp = t_micro.saturating_mul(MILLI_SCALE_U128)
            / u128::from(fast_s_mh.max(MIN_STABILITY_MILLI_HOURS));
        let slow_exp = t_micro.saturating_mul(MILLI_SCALE_U128)
            / u128::from(slow_s_mh.max(MIN_STABILITY_MILLI_HOURS));

        let r_fast = u128::from(exp_neg_micro(fast_exp));
        let r_slow = u128::from(exp_neg_micro(slow_exp));
        let combined = (u128::from(fast_weight_ppm)
            .saturating_mul(r_fast)
            .saturating_add(u128::from(slow_weight_ppm).saturating_mul(r_slow)))
            / PPM_SCALE_U128;
        clamp_u128_to_ppm(combined)
    }

    /// Compute the optimal next review interval in hours by exact binary search over
    /// the monotonic retrievability curve `R(t) >= target_retrievability_ppm`.
    pub fn next_interval_hours(&self, state: &RwkvState, target_retrievability_ppm: u64) -> u64 {
        let target = target_retrievability_ppm.clamp(TARGET_PPM_CLAMP_MIN, TARGET_PPM_CLAMP_MAX);
        if self.retrievability_ppm(state, MIN_INTERVAL_HOURS) < target {
            return MIN_INTERVAL_HOURS;
        }
        let mut low = MIN_INTERVAL_HOURS;
        let mut high = MAX_INTERVAL_HOURS;
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if self.retrievability_ppm(state, mid) >= target {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        low
    }

    /// Produce a full fixed-point prediction after `events` and `elapsed_since_last_hours`.
    pub fn predict(
        &self,
        events: &[ReviewEvent],
        elapsed_since_last_hours: u64,
        target_retrievability_ppm: u64,
    ) -> RetrievabilityPrediction {
        let state = self.evaluate_history(events);
        let (fast_s_mh, slow_s_mh, slow_weight_ppm, difficulty_milli) =
            self.readout_parameters(&state);
        let fast_weight_ppm = PPM_SCALE.saturating_sub(slow_weight_ppm);
        let effective_stability = (u128::from(fast_weight_ppm)
            .saturating_mul(u128::from(fast_s_mh))
            .saturating_add(u128::from(slow_weight_ppm).saturating_mul(u128::from(slow_s_mh))))
            / PPM_SCALE_U128;

        RetrievabilityPrediction {
            retrievability_ppm: self.retrievability_ppm(&state, elapsed_since_last_hours),
            next_interval_hours: self.next_interval_hours(&state, target_retrievability_ppm),
            stability_milli_hours: clamp_u128_to_stability(effective_stability),
            difficulty_milli,
        }
    }
}

/// Compute an opt-in, read-only advisory [`SalienceHint`] for one record.
///
/// Returns `None` whenever scoring is disabled (`RetrievabilityMode::Disabled`) or
/// the record is suppressed (`CustodyDisposition::Suppressed`), ensuring retention
/// suppression and custody barriers are never bypassed.
pub fn compute_salience_hint(
    config: &RetrievabilityConfig,
    custody: CustodyDisposition,
    sequence: &ReviewSequence,
    elapsed_since_last_hours: u64,
) -> Option<SalienceHint> {
    if custody != CustodyDisposition::Eligible {
        return None;
    }
    let model = match config.mode {
        RetrievabilityMode::Disabled => return None,
        RetrievabilityMode::Enabled(kind) => kind,
    };
    let prediction = match model {
        RetrievabilityModelKind::Recency => config.recency.predict(
            &sequence.events,
            elapsed_since_last_hours,
            config.target_retrievability_ppm,
        ),
        RetrievabilityModelKind::Fsrs => config.fsrs.predict(
            &sequence.events,
            elapsed_since_last_hours,
            config.target_retrievability_ppm,
        ),
        RetrievabilityModelKind::Rwkv => config.rwkv.predict(
            &sequence.events,
            elapsed_since_last_hours,
            config.target_retrievability_ppm,
        ),
    };
    Some(SalienceHint {
        record_id: sequence.record_id,
        model,
        retrievability_ppm: prediction.retrievability_ppm,
        review_urgency_ppm: PPM_SCALE.saturating_sub(prediction.retrievability_ppm),
        next_interval_hours: prediction.next_interval_hours,
        stability_milli_hours: prediction.stability_milli_hours,
        difficulty_milli: prediction.difficulty_milli,
        advisory: AdvisoryTag::ReadOnlyAdvisory,
    })
}

/// Exact integer benchmark metrics for one retrievability model on a review fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelBenchmarkMetrics {
    pub model: RetrievabilityModelKind,
    /// Number of sequential next-review transitions evaluated.
    pub evaluated_transitions: u64,
    /// Mean Brier score scaled by `1_000_000` (`0` = perfect, `1_000_000` = worst).
    pub brier_score_ppm: u64,
    /// Mean negative log-likelihood proxy in micro-nats (lower is better).
    pub log_loss_micro: u64,
    /// Pairwise concordance / ROC-AUC ranking accuracy in ppm (`0..=1_000_000`, higher is better).
    pub ranking_accuracy_ppm: u64,
    /// Total positive-vs-negative pairs compared for ranking accuracy.
    pub ranking_pairs: u64,
}

/// Deterministic comparison report across `RecencyBaseline`, `FsrsBaseline`,
/// and `RwkvRecurrentPredictor` on a frozen review-history fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetrievabilityBenchmarkReport {
    pub sequence_count: u64,
    pub evaluated_transitions: u64,
    pub recency: ModelBenchmarkMetrics,
    pub fsrs: ModelBenchmarkMetrics,
    pub rwkv: ModelBenchmarkMetrics,
    pub best_brier_model: RetrievabilityModelKind,
    pub best_log_loss_model: RetrievabilityModelKind,
    pub best_ranking_model: RetrievabilityModelKind,
}

/// Evaluate `RecencyBaseline`, `FsrsBaseline`, and `RwkvRecurrentPredictor` on a
/// frozen review-history fixture using exact fixed-point Brier score, log-loss proxy,
/// and pairwise ranking accuracy.
pub fn compare_retrievability_models(fixture: &[ReviewSequence]) -> RetrievabilityBenchmarkReport {
    compare_retrievability_models_with(
        fixture,
        RecencyBaseline::default(),
        FsrsBaseline::default(),
        RwkvRecurrentPredictor::default(),
    )
}

/// Parameterized variant of [`compare_retrievability_models`] with explicit model configs.
pub fn compare_retrievability_models_with(
    fixture: &[ReviewSequence],
    recency_model: RecencyBaseline,
    fsrs_model: FsrsBaseline,
    rwkv_model: RwkvRecurrentPredictor,
) -> RetrievabilityBenchmarkReport {
    let mut recency_acc = ScoreAccumulator::new(RetrievabilityModelKind::Recency);
    let mut fsrs_acc = ScoreAccumulator::new(RetrievabilityModelKind::Fsrs);
    let mut rwkv_acc = ScoreAccumulator::new(RetrievabilityModelKind::Rwkv);

    for sequence in fixture {
        let mut fsrs_state = FsrsState::default();
        let mut rwkv_state = RwkvState::default();
        for (index, &event) in sequence.events.iter().enumerate() {
            if index > 0 {
                let recency_p = recency_model.retrievability_ppm(event.elapsed_hours);
                let fsrs_p = fsrs_model
                    .retrievability_ppm(event.elapsed_hours, fsrs_state.stability_milli_hours);
                let rwkv_p = rwkv_model.retrievability_ppm(&rwkv_state, event.elapsed_hours);
                let outcome = event.rating.outcome();
                recency_acc.record(recency_p, outcome);
                fsrs_acc.record(fsrs_p, outcome);
                rwkv_acc.record(rwkv_p, outcome);
            }
            fsrs_state = fsrs_model.step(&fsrs_state, event);
            rwkv_state = rwkv_model.step(&rwkv_state, event);
        }
    }

    let recency = recency_acc.finish();
    let fsrs = fsrs_acc.finish();
    let rwkv = rwkv_acc.finish();

    let all = [rwkv, fsrs, recency];
    let best_brier_model = select_best_lower(&all, |m| m.brier_score_ppm);
    let best_log_loss_model = select_best_lower(&all, |m| m.log_loss_micro);
    let best_ranking_model = select_best_higher(&all, |m| m.ranking_accuracy_ppm);

    let sequence_count = fixture
        .iter()
        .fold(0_u64, |count, _| count.saturating_add(1));

    RetrievabilityBenchmarkReport {
        sequence_count,
        evaluated_transitions: recency.evaluated_transitions,
        recency,
        fsrs,
        rwkv,
        best_brier_model,
        best_log_loss_model,
        best_ranking_model,
    }
}

struct ScoreAccumulator {
    model: RetrievabilityModelKind,
    count: u64,
    brier_sum: u128,
    log_loss_sum: u128,
    recalled_predictions: Vec<u64>,
    forgotten_predictions: Vec<u64>,
}

impl ScoreAccumulator {
    fn new(model: RetrievabilityModelKind) -> Self {
        Self {
            model,
            count: 0,
            brier_sum: 0,
            log_loss_sum: 0,
            recalled_predictions: Vec::new(),
            forgotten_predictions: Vec::new(),
        }
    }

    fn record(&mut self, predicted_ppm: u64, outcome: RecallOutcome) {
        let clamped_p = predicted_ppm.min(PPM_SCALE);
        let target = match outcome {
            RecallOutcome::Recalled => PPM_SCALE,
            RecallOutcome::Forgotten => 0,
        };
        let diff = u128::from(clamped_p.abs_diff(target));
        let sq_err = diff.saturating_mul(diff) / PPM_SCALE_U128;
        self.brier_sum = self.brier_sum.saturating_add(sq_err);

        let prob_of_actual = match outcome {
            RecallOutcome::Recalled => clamped_p,
            RecallOutcome::Forgotten => PPM_SCALE.saturating_sub(clamped_p),
        };
        self.log_loss_sum = self
            .log_loss_sum
            .saturating_add(u128::from(neg_ln_ppm(prob_of_actual)));

        match outcome {
            RecallOutcome::Recalled => self.recalled_predictions.push(clamped_p),
            RecallOutcome::Forgotten => self.forgotten_predictions.push(clamped_p),
        }
        self.count = self.count.saturating_add(1);
    }

    fn finish(self) -> ModelBenchmarkMetrics {
        let (brier_score_ppm, log_loss_micro) = if self.count == 0 {
            (0, 0)
        } else {
            let denom = u128::from(self.count);
            let brier = clamp_u128_to_u64(self.brier_sum / denom);
            let log_loss = clamp_u128_to_u64(self.log_loss_sum / denom);
            (brier, log_loss)
        };

        let mut total_pairs = 0_u128;
        let mut weighted_hits = 0_u128;
        for &pos in &self.recalled_predictions {
            for &neg in &self.forgotten_predictions {
                total_pairs = total_pairs.saturating_add(1);
                if pos > neg {
                    weighted_hits = weighted_hits.saturating_add(PAIR_CONCORDANT_WEIGHT);
                } else if pos == neg {
                    weighted_hits = weighted_hits.saturating_add(PAIR_TIED_WEIGHT);
                }
            }
        }

        let ranking_accuracy_ppm = if total_pairs == 0 {
            NEUTRAL_RANKING_ACCURACY_PPM
        } else {
            let denom = total_pairs.saturating_mul(PAIR_CONCORDANT_WEIGHT);
            clamp_u128_to_ppm(weighted_hits.saturating_mul(PPM_SCALE_U128) / denom)
        };

        ModelBenchmarkMetrics {
            model: self.model,
            evaluated_transitions: self.count,
            brier_score_ppm,
            log_loss_micro,
            ranking_accuracy_ppm,
            ranking_pairs: clamp_u128_to_u64(total_pairs),
        }
    }
}

fn select_best_lower(
    metrics: &[ModelBenchmarkMetrics; 3],
    key: fn(&ModelBenchmarkMetrics) -> u64,
) -> RetrievabilityModelKind {
    let mut best = metrics[0];
    for &candidate in &metrics[1..] {
        if key(&candidate) < key(&best) {
            best = candidate;
        }
    }
    best.model
}

fn select_best_higher(
    metrics: &[ModelBenchmarkMetrics; 3],
    key: fn(&ModelBenchmarkMetrics) -> u64,
) -> RetrievabilityModelKind {
    let mut best = metrics[0];
    for &candidate in &metrics[1..] {
        if key(&candidate) > key(&best) {
            best = candidate;
        }
    }
    best.model
}

/// Exact fixed-point `exp(-x_micro / 1_000_000)` in ppm (`0..=1_000_000`).
///
/// Uses `exp(-u) = 1 / exp(u)` over `[0, ln(2))` where all Taylor terms of `exp(u)`
/// are non-negative, guaranteeing monotonic non-increasing output across every input
/// including halving boundaries.
fn exp_neg_micro(x_micro: u128) -> u64 {
    if x_micro == 0 {
        return PPM_SCALE;
    }
    let halvings = x_micro / LN2_MICRO_U128;
    if halvings >= MAX_EXP_HALVINGS {
        return 0;
    }
    let rem = x_micro % LN2_MICRO_U128;
    let mut sum = NANO_SCALE_U128;
    let mut term = NANO_SCALE_U128;
    for k in 1..=EXP_TAYLOR_TERMS {
        term = term.saturating_mul(rem) / k.saturating_mul(PPM_SCALE_U128);
        sum = sum.saturating_add(term);
    }
    let base = PPM_SCALE_U128.saturating_mul(NANO_SCALE_U128) / sum.max(1);
    let shift = halvings as u32;
    let shifted = base.checked_shr(shift).unwrap_or(0);
    clamp_u128_to_ppm(shifted)
}

/// Exact fixed-point `-ln(p_ppm / 1_000_000)` in micro-nats.
fn neg_ln_ppm(p_ppm: u64) -> u64 {
    let mut scaled = u128::from(p_ppm.clamp(LOG_LOSS_EPSILON_PPM, PPM_SCALE));
    let mut doublings = 0_u128;
    while scaled < HALF_PPM_U128 {
        scaled = scaled.saturating_mul(2);
        doublings = doublings.saturating_add(1);
    }
    let z = PPM_SCALE_U128.saturating_sub(scaled);
    let mut z_pow = z;
    let mut series = 0_u128;
    for k in 1..=LOG_SERIES_TERMS {
        series = series.saturating_add(z_pow / k);
        z_pow = z_pow.saturating_mul(z) / PPM_SCALE_U128;
    }
    let total = doublings
        .saturating_mul(LN2_MICRO_U128)
        .saturating_add(series);
    clamp_u128_to_u64(total)
}

fn wkv_readout_milli(num: i128, den: u128) -> i64 {
    let effective_den = den.saturating_add(RWKV_PRIOR_DENOM).min(i128::MAX as u128);
    let denom_i128 = effective_den as i128;
    let ratio = num / denom_i128.max(1);
    let clamped = ratio.clamp(
        i128::from(RWKV_READOUT_CLAMP_LOW),
        i128::from(RWKV_READOUT_CLAMP_HIGH),
    );
    clamp_i128_to_i64(clamped)
}

fn scale_i128_by_ppm(value: i128, ppm: u128) -> i128 {
    let factor = ppm.min(PPM_SCALE_U128) as i128;
    let scale = i128::from(PPM_SCALE);
    value.saturating_mul(factor) / scale
}

fn isqrt_u128(value: u128) -> u128 {
    if value <= 1 {
        return value;
    }
    let shift = (u128::BITS - value.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x.saturating_add(value / x)) / 2;
        if next >= x {
            return x;
        }
        x = next;
    }
}

fn clamp_u128_to_ppm(value: u128) -> u64 {
    value.min(PPM_SCALE_U128) as u64
}

fn clamp_u128_to_u64(value: u128) -> u64 {
    value.min(u128::from(u64::MAX)) as u64
}

fn clamp_u128_to_interval(value: u128) -> u64 {
    value.clamp(
        u128::from(MIN_INTERVAL_HOURS),
        u128::from(MAX_INTERVAL_HOURS),
    ) as u64
}

fn clamp_u128_to_stability(value: u128) -> u64 {
    value.clamp(
        u128::from(MIN_STABILITY_MILLI_HOURS),
        u128::from(MAX_STABILITY_MILLI_HOURS),
    ) as u64
}

fn clamp_i128_to_difficulty(value: i128) -> u64 {
    value.clamp(
        i128::from(MIN_DIFFICULTY_MILLI),
        i128::from(MAX_DIFFICULTY_MILLI),
    ) as u64
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(byte: u8) -> mneme_core::RecordId {
        mneme_core::RecordId::from_bytes([byte; 16])
    }

    fn frozen_review_fixture() -> Vec<ReviewSequence> {
        vec![
            // Well-consolidated item recalled cleanly across expanding intervals.
            ReviewSequence {
                record_id: rid(1),
                events: vec![
                    ReviewEvent::new(0, ReviewRating::Good),
                    ReviewEvent::new(24, ReviewRating::Good),
                    ReviewEvent::new(72, ReviewRating::Easy),
                    ReviewEvent::new(192, ReviewRating::Good),
                    ReviewEvent::new(400, ReviewRating::Good),
                    ReviewEvent::new(720, ReviewRating::Easy),
                ],
            },
            // Another strong item surviving multi-week gaps.
            ReviewSequence {
                record_id: rid(2),
                events: vec![
                    ReviewEvent::new(0, ReviewRating::Easy),
                    ReviewEvent::new(48, ReviewRating::Good),
                    ReviewEvent::new(144, ReviewRating::Good),
                    ReviewEvent::new(336, ReviewRating::Good),
                    ReviewEvent::new(600, ReviewRating::Good),
                ],
            },
            // Hard/leech item repeatedly lapsing on medium gaps.
            ReviewSequence {
                record_id: rid(3),
                events: vec![
                    ReviewEvent::new(0, ReviewRating::Again),
                    ReviewEvent::new(24, ReviewRating::Again),
                    ReviewEvent::new(18, ReviewRating::Hard),
                    ReviewEvent::new(72, ReviewRating::Again),
                    ReviewEvent::new(12, ReviewRating::Good),
                    ReviewEvent::new(96, ReviewRating::Again),
                ],
            },
            // Item that forgets after an overly long gap, then recovers on short spacing.
            ReviewSequence {
                record_id: rid(4),
                events: vec![
                    ReviewEvent::new(0, ReviewRating::Hard),
                    ReviewEvent::new(48, ReviewRating::Good),
                    ReviewEvent::new(500, ReviewRating::Again),
                    ReviewEvent::new(12, ReviewRating::Good),
                    ReviewEvent::new(36, ReviewRating::Good),
                    ReviewEvent::new(96, ReviewRating::Good),
                ],
            },
            // Fragile item that fails quickly when neglected.
            ReviewSequence {
                record_id: rid(5),
                events: vec![
                    ReviewEvent::new(0, ReviewRating::Hard),
                    ReviewEvent::new(96, ReviewRating::Again),
                    ReviewEvent::new(48, ReviewRating::Again),
                    ReviewEvent::new(12, ReviewRating::Hard),
                    ReviewEvent::new(120, ReviewRating::Again),
                ],
            },
        ]
    }

    #[test]
    fn default_config_is_disabled_and_suppressed_records_emit_no_hint() {
        let sequence = ReviewSequence {
            record_id: rid(7),
            events: vec![
                ReviewEvent::new(0, ReviewRating::Good),
                ReviewEvent::new(24, ReviewRating::Good),
            ],
        };
        let default_cfg = RetrievabilityConfig::default();
        assert_eq!(default_cfg.mode, RetrievabilityMode::Disabled);
        assert_eq!(
            compute_salience_hint(&default_cfg, CustodyDisposition::Eligible, &sequence, 48),
            None
        );

        let enabled_cfg = RetrievabilityConfig::enabled(RetrievabilityModelKind::Rwkv);
        assert_eq!(
            compute_salience_hint(&enabled_cfg, CustodyDisposition::Suppressed, &sequence, 48),
            None
        );
        let hint = compute_salience_hint(&enabled_cfg, CustodyDisposition::Eligible, &sequence, 48)
            .expect("eligible enabled hint");
        assert_eq!(hint.record_id, rid(7));
        assert_eq!(hint.model, RetrievabilityModelKind::Rwkv);
        assert_eq!(hint.advisory, AdvisoryTag::ReadOnlyAdvisory);
        assert_eq!(hint.retrievability_ppm + hint.review_urgency_ppm, PPM_SCALE);
    }

    #[test]
    fn exp_neg_micro_is_exact_at_zero_and_monotonic_across_halvings() {
        assert_eq!(exp_neg_micro(0), PPM_SCALE);
        let mut prev = exp_neg_micro(0);
        for x in [
            1_u128, 100, 693_145, 693_146, 693_147, 693_148, 1_386_293, 1_386_294, 1_386_295,
            5_000_000, 20_000_000,
        ] {
            let cur = exp_neg_micro(x);
            assert!(cur <= prev, "exp_neg_micro({x})={cur} exceeded prev={prev}");
            prev = cur;
        }
        assert_eq!(exp_neg_micro(LN2_MICRO_U128), 500_000);
        assert_eq!(exp_neg_micro(LN2_MICRO_U128 * 2), 250_000);
    }

    #[test]
    fn fsrs_exact_power_law_and_stability_growth_on_spacing() {
        let fsrs = FsrsBaseline::new();
        assert_eq!(fsrs.retrievability_ppm(0, 72_000), PPM_SCALE);
        assert_eq!(fsrs.retrievability_ppm(72, 72_000), 900_000);
        assert_eq!(fsrs.next_interval_hours(72_000, 900_000), 72);

        let good_seq = vec![
            ReviewEvent::new(0, ReviewRating::Good),
            ReviewEvent::new(72, ReviewRating::Good),
        ];
        let lapse_seq = vec![
            ReviewEvent::new(0, ReviewRating::Good),
            ReviewEvent::new(72, ReviewRating::Again),
        ];
        let good_pred = fsrs.predict(&good_seq, 72, DEFAULT_TARGET_RETRIEVABILITY_PPM);
        let lapse_pred = fsrs.predict(&lapse_seq, 72, DEFAULT_TARGET_RETRIEVABILITY_PPM);
        assert!(good_pred.stability_milli_hours > lapse_pred.stability_milli_hours);
        assert!(good_pred.retrievability_ppm > lapse_pred.retrievability_ppm);
        assert!(good_pred.next_interval_hours > lapse_pred.next_interval_hours);
    }

    #[test]
    fn rwkv_recurrent_state_separates_consolidated_from_leech_items() {
        let rwkv = RwkvRecurrentPredictor::new();
        let consolidated = vec![
            ReviewEvent::new(0, ReviewRating::Good),
            ReviewEvent::new(24, ReviewRating::Good),
            ReviewEvent::new(72, ReviewRating::Easy),
            ReviewEvent::new(168, ReviewRating::Good),
        ];
        let leech = vec![
            ReviewEvent::new(0, ReviewRating::Again),
            ReviewEvent::new(24, ReviewRating::Again),
            ReviewEvent::new(24, ReviewRating::Hard),
            ReviewEvent::new(48, ReviewRating::Again),
        ];
        let strong = rwkv.predict(&consolidated, 120, DEFAULT_TARGET_RETRIEVABILITY_PPM);
        let weak = rwkv.predict(&leech, 120, DEFAULT_TARGET_RETRIEVABILITY_PPM);
        assert!(strong.retrievability_ppm > weak.retrievability_ppm);
        assert!(strong.next_interval_hours > weak.next_interval_hours);
        assert!(strong.difficulty_milli < weak.difficulty_milli);
    }

    #[test]
    fn benchmark_compares_all_three_models_deterministically_on_frozen_fixture() {
        let fixture = frozen_review_fixture();
        let report_a = compare_retrievability_models(&fixture);
        let report_b = compare_retrievability_models(&fixture);
        assert_eq!(report_a, report_b);
        assert_eq!(report_a.sequence_count, 5);
        assert_eq!(report_a.evaluated_transitions, 23);

        // Adaptive models (FSRS and RWKV) outperform pure recency on ranking and Brier score
        // across mixed consolidated + leech trajectories.
        assert!(report_a.rwkv.ranking_accuracy_ppm > report_a.recency.ranking_accuracy_ppm);
        assert!(report_a.fsrs.ranking_accuracy_ppm > report_a.recency.ranking_accuracy_ppm);
        assert!(report_a.rwkv.brier_score_ppm < report_a.recency.brier_score_ppm);
        assert!(report_a.fsrs.brier_score_ppm < report_a.recency.brier_score_ppm);
        assert_ne!(report_a.best_brier_model, RetrievabilityModelKind::Recency);
        assert_ne!(
            report_a.best_ranking_model,
            RetrievabilityModelKind::Recency
        );
    }
}

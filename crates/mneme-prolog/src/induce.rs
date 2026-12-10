//! `#104` ALBI bounded iterative Prolog Horn-clause rule induction seam.
//!
//! Generates bounded, range-restricted, singleton-free Horn clauses seeded from
//! witnessed background-fact paths around uncovered positive examples, verifies
//! every candidate using `mneme-prolog`'s own safe SLG evaluator
//! ([`crate::slg::Engine`]) for positive coverage and strict zero-falsification
//! over negative examples, and returns reviewable rules strictly tagged
//! `status = mneme_datalog::EpistemicStatus::Proposed` with exact coverage
//! receipts.

use std::collections::{BTreeMap, BTreeSet};

/// Fixed-point denominator representing `1.000000` (`1_000_000` ppm).
pub const INDUCTION_SCORE_SCALE: u128 = 1_000_000;
/// Default maximum body literals per induced Horn clause.
pub const DEFAULT_MAX_BODY_LITERALS: u32 = 3;
/// Hard ceiling on body literals per induced Horn clause.
pub const HARD_MAX_BODY_LITERALS: u32 = 4;
/// Default maximum candidate clauses generated per iteration.
pub const DEFAULT_MAX_CANDIDATES_PER_ITERATION: u32 = 256;
/// Hard ceiling on candidate clauses generated per iteration.
pub const HARD_MAX_CANDIDATES_PER_ITERATION: u32 = 2_048;
/// Default maximum induced rules returned in one report.
pub const DEFAULT_MAX_RULES: u32 = 8;
/// Hard ceiling on induced rules returned in one report.
pub const HARD_MAX_RULES: u32 = 64;
/// Default maximum ALBI refinement iterations.
pub const DEFAULT_MAX_ITERATIONS: u32 = 8;
/// Hard ceiling on ALBI refinement iterations.
pub const HARD_MAX_ITERATIONS: u32 = 64;
/// Default total SLG evaluation step budget across all verification calls.
pub const DEFAULT_MAX_EVAL_STEPS: u64 = 250_000;
/// Hard ceiling on total SLG evaluation steps.
pub const HARD_MAX_EVAL_STEPS: u64 = 2_000_000;
/// Default per-goal SLG step cap during candidate verification.
pub const DEFAULT_PER_GOAL_STEPS: u64 = 10_000;
/// Default maximum positive seeds expanded per iteration.
pub const DEFAULT_MAX_SEEDS_PER_ITERATION: u32 = 8;

const DEFAULT_TERM_DEPTH: usize = 8;
const DEFAULT_TERM_COLLECTION: usize = 16;
const RULE_VERSION: &str = "albi-v1";
const MAX_JOIN_BRANCH_PER_SEED: usize = 64;
const MAX_CANDIDATE_WITNESS_FACTS: usize = 64;

/// Whether candidate generation may include the target predicate in rule bodies
/// (for bounded positive recursion evaluated via SLG tabling).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum RecursionPolicy {
    /// Exclude the target predicate from generated rule bodies.
    Disallowed,
    /// Allow the target predicate in generated rule bodies (evaluated safely via SLG tabling).
    #[default]
    Allowed,
}

/// Whether candidate generation may retain ground constants from witnessed facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ConstantPolicy {
    /// Only generate pure relational join clauses without ground constants.
    Disallowed,
    /// Allow ground constants from witnessed background facts alongside join variables.
    #[default]
    Allowed,
}

/// Failure returned by [`induce_horn_rules`] on invalid inputs or budgets.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InductionError {
    #[error("invalid induction budget: {0}")]
    InvalidBudget(String),
    #[error("invalid induction atom: {0}")]
    InvalidAtom(String),
    #[error("positive examples must share one target predicate and arity")]
    MixedTargetPredicate,
    #[error("target predicate arity must be positive")]
    ZeroArityTarget,
    #[error("contradictory example appears in both positive and negative sets")]
    ContradictoryExamples,
}

/// Finite operational bounds for [`induce_horn_rules`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InductionBudget {
    /// Maximum positive body literals per induced clause (`1..=4`).
    pub max_body_literals: u32,
    /// Maximum distinct candidate clauses evaluated per iteration (`1..=2_048`).
    pub max_candidates_per_iteration: u32,
    /// Maximum induced rules emitted in the final report (`1..=64`).
    pub max_rules: u32,
    /// Maximum iterative refinement rounds (`1..=64`).
    pub max_iterations: u32,
    /// Total metered SLG evaluation steps across the induction run (`1..=2_000_000`).
    pub max_eval_steps: u64,
    /// Maximum SLG evaluation steps allowed for one individual goal check.
    pub per_goal_steps: u64,
    /// Term depth and collection profile enforced on all atoms and derivations.
    pub term_profile: crate::TermProfile,
    /// Whether positive recursion on the target predicate is permitted.
    pub recursion: RecursionPolicy,
    /// Whether witnessed ground constants may appear in rule bodies.
    pub constants: ConstantPolicy,
}

impl Default for InductionBudget {
    fn default() -> Self {
        Self {
            max_body_literals: DEFAULT_MAX_BODY_LITERALS,
            max_candidates_per_iteration: DEFAULT_MAX_CANDIDATES_PER_ITERATION,
            max_rules: DEFAULT_MAX_RULES,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            max_eval_steps: DEFAULT_MAX_EVAL_STEPS,
            per_goal_steps: DEFAULT_PER_GOAL_STEPS,
            term_profile: crate::TermProfile {
                max_depth: DEFAULT_TERM_DEPTH,
                max_collection: DEFAULT_TERM_COLLECTION,
                references_allowed: false,
            },
            recursion: RecursionPolicy::Allowed,
            constants: ConstantPolicy::Allowed,
        }
    }
}

impl InductionBudget {
    /// Validate all finite bounds fail-closed.
    pub fn validate(&self) -> Result<(), InductionError> {
        if self.max_body_literals == 0 || self.max_body_literals > HARD_MAX_BODY_LITERALS {
            return Err(InductionError::InvalidBudget(format!(
                "max_body_literals {} must be in 1..={HARD_MAX_BODY_LITERALS}",
                self.max_body_literals
            )));
        }
        if self.max_candidates_per_iteration == 0
            || self.max_candidates_per_iteration > HARD_MAX_CANDIDATES_PER_ITERATION
        {
            return Err(InductionError::InvalidBudget(format!(
                "max_candidates_per_iteration {} must be in 1..={HARD_MAX_CANDIDATES_PER_ITERATION}",
                self.max_candidates_per_iteration
            )));
        }
        if self.max_rules == 0 || self.max_rules > HARD_MAX_RULES {
            return Err(InductionError::InvalidBudget(format!(
                "max_rules {} must be in 1..={HARD_MAX_RULES}",
                self.max_rules
            )));
        }
        if self.max_iterations == 0 || self.max_iterations > HARD_MAX_ITERATIONS {
            return Err(InductionError::InvalidBudget(format!(
                "max_iterations {} must be in 1..={HARD_MAX_ITERATIONS}",
                self.max_iterations
            )));
        }
        if self.max_eval_steps == 0 || self.max_eval_steps > HARD_MAX_EVAL_STEPS {
            return Err(InductionError::InvalidBudget(format!(
                "max_eval_steps {} must be in 1..={HARD_MAX_EVAL_STEPS}",
                self.max_eval_steps
            )));
        }
        if self.per_goal_steps == 0 || self.per_goal_steps > self.max_eval_steps {
            return Err(InductionError::InvalidBudget(
                "per_goal_steps must be in 1..=max_eval_steps".to_owned(),
            ));
        }
        if self.term_profile.max_depth == 0 || self.term_profile.max_collection == 0 {
            return Err(InductionError::InvalidBudget(
                "term_profile bounds must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Terminal outcome of one bounded ALBI rule induction run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InductionStatus {
    /// Every positive example is covered with zero negative falsifications.
    Complete,
    /// Some positive examples remain uncovered, with zero negative falsifications.
    Partial,
    /// No valid zero-falsification rule covered any positive example.
    NoRuleFound,
    /// The input positive example set was empty.
    NoPositiveExamples,
    /// Evaluation step budget was exhausted before completing all iterations.
    BudgetExhausted,
}

/// Exact SLG-verified coverage receipt for one induced Horn clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageReceipt {
    /// All positive examples derivable once this rule is added to prior induced rules.
    pub positive_covered: Vec<crate::Atom>,
    /// Positive examples newly covered in the iteration that selected this rule.
    pub newly_covered: Vec<crate::Atom>,
    pub positive_total: u32,
    pub negative_checked: u32,
    /// Verified count of falsified negative examples (always `0` for admitted rules).
    pub negative_falsified: u32,
    /// Exact fixed-point positive coverage ratio (`0..=1_000_000` ppm).
    pub positive_coverage_ppm: u128,
    /// Metered SLG resolution steps consumed verifying this candidate.
    pub slg_steps_used: u64,
}

/// One induced range-restricted Horn clause strictly tagged `Proposed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposedInducedRule {
    pub rule: crate::Rule,
    /// Strictly `mneme_datalog::EpistemicStatus::Proposed`; induction never auto-promotes.
    pub status: mneme_datalog::EpistemicStatus,
    pub iteration: u32,
    pub receipt: CoverageReceipt,
}

/// Aggregate result of bounded iterative Horn-clause induction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InductionReport {
    pub status: InductionStatus,
    pub target_predicate: Option<String>,
    pub target_arity: u32,
    pub proposed_rules: Vec<ProposedInducedRule>,
    pub covered_positives: Vec<crate::Atom>,
    pub uncovered_positives: Vec<crate::Atom>,
    pub total_positive_coverage_ppm: u128,
    pub total_negative_checked: u32,
    /// Verified negative falsifications of the combined induced rule set (always `0`).
    pub total_negative_falsified: u32,
    pub iterations_run: u32,
    pub candidates_evaluated: u64,
    pub total_slg_steps: u64,
}

/// Induce bounded, range-restricted Horn clauses explaining `positive_examples`
/// over `background_facts` with strict zero-falsification over `negative_examples`.
///
/// Every candidate clause is checked for range restriction and singleton-freedom
/// via [`crate::ensure_rule_variables`], checked for stratification via
/// [`crate::slg::check_stratified`], and verified using `mneme-prolog`'s own
/// safe SLG engine ([`crate::slg::Engine`]). Every returned rule is strictly
/// tagged `mneme_datalog::EpistemicStatus::Proposed`.
pub fn induce_horn_rules(
    background_facts: &[crate::Atom],
    positive_examples: &[crate::Atom],
    negative_examples: &[crate::Atom],
    budget: InductionBudget,
) -> Result<InductionReport, InductionError> {
    budget.validate()?;

    let validated_bg = validate_ground_atoms(background_facts, budget.term_profile)?;
    let validated_pos = validate_ground_atoms(positive_examples, budget.term_profile)?;
    let validated_neg = validate_ground_atoms(negative_examples, budget.term_profile)?;

    if validated_pos.is_empty() {
        return Ok(InductionReport {
            status: InductionStatus::NoPositiveExamples,
            target_predicate: None,
            target_arity: 0,
            proposed_rules: Vec::new(),
            covered_positives: Vec::new(),
            uncovered_positives: Vec::new(),
            total_positive_coverage_ppm: 0,
            total_negative_checked: saturating_usize_to_u32(validated_neg.len()),
            total_negative_falsified: 0,
            iterations_run: 0,
            candidates_evaluated: 0,
            total_slg_steps: 0,
        });
    }

    let (target_pred, target_arity) = resolve_target_signature(&validated_pos)?;
    ensure_disjoint_examples(&validated_pos, &validated_neg)?;

    let mut remaining_steps = budget.max_eval_steps;
    let mut total_slg_steps = 0_u64;
    let mut candidates_evaluated = 0_u64;
    let mut iterations_run = 0_u32;
    let mut budget_exhausted = false;

    let mut selected_rules: Vec<crate::Rule> = Vec::new();
    let mut proposed_rules: Vec<ProposedInducedRule> = Vec::new();
    let mut covered_set: BTreeSet<crate::Atom> = BTreeSet::new();

    // Check if any positive examples are already entailed by background_facts alone.
    let initial_eval = evaluate_program(
        &validated_bg,
        &selected_rules,
        &validated_pos,
        &validated_neg,
        budget,
        remaining_steps,
    );
    total_slg_steps = total_slg_steps.saturating_add(initial_eval.steps_used);
    remaining_steps = remaining_steps.saturating_sub(initial_eval.steps_used);
    for atom in initial_eval.covered_positives {
        covered_set.insert(atom);
    }

    for iter_idx in 1..=budget.max_iterations {
        let uncovered: Vec<crate::Atom> = validated_pos
            .iter()
            .filter(|atom| !covered_set.contains(*atom))
            .cloned()
            .collect();
        if uncovered.is_empty() || saturating_usize_to_u32(proposed_rules.len()) >= budget.max_rules
        {
            break;
        }
        if remaining_steps == 0 {
            budget_exhausted = true;
            break;
        }
        iterations_run = iter_idx;

        // Include currently entailed target positives as witnessed facts when
        // positive recursion is enabled (enabling e.g. ancestor(X,Z) :- parent(X,Y), ancestor(Y,Z)).
        let mut witness_facts = validated_bg.clone();
        if budget.recursion == RecursionPolicy::Allowed {
            for pos in &covered_set {
                if !witness_facts.contains(pos) {
                    witness_facts.push(pos.clone());
                }
            }
        }

        let candidates = generate_candidates(
            &target_pred,
            target_arity,
            &witness_facts,
            &uncovered,
            budget,
        );
        if candidates.is_empty() {
            break;
        }

        let mut best: Option<ScoredCandidate> = None;
        for candidate_body in candidates {
            if remaining_steps == 0 {
                budget_exhausted = true;
                break;
            }
            let rule = build_candidate_rule(
                &target_pred,
                target_arity,
                candidate_body,
                iter_idx,
                candidates_evaluated,
            );
            if !is_valid_candidate_rule(&rule, &selected_rules, budget.term_profile) {
                continue;
            }

            let mut trial_rules = selected_rules.clone();
            trial_rules.push(rule.clone());
            candidates_evaluated = candidates_evaluated.saturating_add(1);

            let eval = evaluate_program(
                &validated_bg,
                &trial_rules,
                &validated_pos,
                &validated_neg,
                budget,
                remaining_steps,
            );
            total_slg_steps = total_slg_steps.saturating_add(eval.steps_used);
            remaining_steps = remaining_steps.saturating_sub(eval.steps_used);
            if eval.hit_budget {
                budget_exhausted = true;
                break;
            }
            // Strict zero-falsification requirement on negative examples.
            if eval.negative_falsified > 0 {
                continue;
            }

            let newly_covered: Vec<crate::Atom> = eval
                .covered_positives
                .iter()
                .filter(|atom| !covered_set.contains(*atom))
                .cloned()
                .collect();
            if newly_covered.is_empty() {
                continue;
            }

            let candidate_score = ScoredCandidate {
                rule,
                covered_positives: eval.covered_positives,
                newly_covered,
                slg_steps_used: eval.steps_used,
            };
            if is_better_candidate(&candidate_score, best.as_ref()) {
                best = Some(candidate_score);
            }
        }

        let Some(winner) = best else {
            break;
        };

        let mut finalized_rule = winner.rule;
        finalized_rule.id = format!(
            "albi-{target_pred}-r{}",
            proposed_rules.len().saturating_add(1)
        );

        for atom in &winner.covered_positives {
            covered_set.insert(atom.clone());
        }
        selected_rules.push(finalized_rule.clone());

        let positive_total = saturating_usize_to_u32(validated_pos.len());
        let positive_coverage_ppm = scaled_ratio_ppm(
            winner.covered_positives.len() as u128,
            validated_pos.len() as u128,
        );
        proposed_rules.push(ProposedInducedRule {
            rule: finalized_rule,
            status: mneme_datalog::EpistemicStatus::Proposed,
            iteration: iter_idx,
            receipt: CoverageReceipt {
                positive_covered: winner.covered_positives,
                newly_covered: winner.newly_covered,
                positive_total,
                negative_checked: saturating_usize_to_u32(validated_neg.len()),
                negative_falsified: 0,
                positive_coverage_ppm,
                slg_steps_used: winner.slg_steps_used,
            },
        });
    }

    // Final independent verification of the combined proposed rule set.
    let final_eval = evaluate_program(
        &validated_bg,
        &selected_rules,
        &validated_pos,
        &validated_neg,
        budget,
        remaining_steps.max(budget.per_goal_steps.min(budget.max_eval_steps)),
    );
    total_slg_steps = total_slg_steps.saturating_add(final_eval.steps_used);

    let covered_positives = final_eval.covered_positives;
    let covered_final_set: BTreeSet<&crate::Atom> = covered_positives.iter().collect();
    let uncovered_positives: Vec<crate::Atom> = validated_pos
        .iter()
        .filter(|atom| !covered_final_set.contains(*atom))
        .cloned()
        .collect();
    let total_positive_coverage_ppm =
        scaled_ratio_ppm(covered_positives.len() as u128, validated_pos.len() as u128);

    let status = if uncovered_positives.is_empty() {
        InductionStatus::Complete
    } else if budget_exhausted {
        InductionStatus::BudgetExhausted
    } else if proposed_rules.is_empty() {
        InductionStatus::NoRuleFound
    } else {
        InductionStatus::Partial
    };

    Ok(InductionReport {
        status,
        target_predicate: Some(target_pred),
        target_arity,
        proposed_rules,
        covered_positives,
        uncovered_positives,
        total_positive_coverage_ppm,
        total_negative_checked: saturating_usize_to_u32(validated_neg.len()),
        total_negative_falsified: final_eval.negative_falsified,
        iterations_run,
        candidates_evaluated,
        total_slg_steps,
    })
}

struct EvalSummary {
    covered_positives: Vec<crate::Atom>,
    negative_falsified: u32,
    steps_used: u64,
    hit_budget: bool,
}

struct ScoredCandidate {
    rule: crate::Rule,
    covered_positives: Vec<crate::Atom>,
    newly_covered: Vec<crate::Atom>,
    slg_steps_used: u64,
}

fn validate_ground_atoms(
    atoms: &[crate::Atom],
    profile: crate::TermProfile,
) -> Result<Vec<crate::Atom>, InductionError> {
    let mut unique = BTreeSet::new();
    let mut out = Vec::with_capacity(atoms.len());
    for atom in atoms {
        crate::check_atom(atom, profile, None, crate::Variables::Forbidden)
            .map_err(|err| InductionError::InvalidAtom(err.to_string()))?;
        if !crate::slg::is_ground_atom(atom) {
            return Err(InductionError::InvalidAtom(
                "induction examples and background facts must be ground".to_owned(),
            ));
        }
        if unique.insert(atom.clone()) {
            out.push(atom.clone());
        }
    }
    Ok(out)
}

fn resolve_target_signature(positives: &[crate::Atom]) -> Result<(String, u32), InductionError> {
    let Some(first) = positives.first() else {
        return Err(InductionError::ZeroArityTarget);
    };
    let arity = saturating_usize_to_u32(first.terms.len());
    if arity == 0 {
        return Err(InductionError::ZeroArityTarget);
    }
    for atom in positives.iter().skip(1) {
        if atom.predicate != first.predicate || saturating_usize_to_u32(atom.terms.len()) != arity {
            return Err(InductionError::MixedTargetPredicate);
        }
    }
    Ok((first.predicate.clone(), arity))
}

fn ensure_disjoint_examples(
    positives: &[crate::Atom],
    negatives: &[crate::Atom],
) -> Result<(), InductionError> {
    let pos_set: BTreeSet<&crate::Atom> = positives.iter().collect();
    for neg in negatives {
        if pos_set.contains(neg) {
            return Err(InductionError::ContradictoryExamples);
        }
    }
    Ok(())
}

fn head_atom_for_target(predicate: &str, arity: u32) -> crate::Atom {
    let count = bound_u32_to_usize(arity);
    let mut terms = Vec::with_capacity(count);
    for idx in 0..count {
        terms.push(crate::Term::Variable(format!("X{idx}")));
    }
    crate::Atom {
        predicate: predicate.to_owned(),
        terms,
    }
}

fn build_candidate_rule(
    target_pred: &str,
    target_arity: u32,
    body_atoms: Vec<crate::Atom>,
    iteration: u32,
    candidate_seq: u64,
) -> crate::Rule {
    crate::Rule {
        id: format!("albi-cand-{iteration}-{candidate_seq}"),
        version: RULE_VERSION.to_owned(),
        head: head_atom_for_target(target_pred, target_arity),
        body: body_atoms
            .into_iter()
            .map(crate::Literal::Positive)
            .collect(),
    }
}

fn is_valid_candidate_rule(
    rule: &crate::Rule,
    existing_rules: &[crate::Rule],
    profile: crate::TermProfile,
) -> bool {
    if crate::check_atom(&rule.head, profile, None, crate::Variables::Allowed).is_err() {
        return false;
    }
    for literal in &rule.body {
        let atom = crate::slg::literal_atom(literal);
        if crate::check_atom(atom, profile, None, crate::Variables::Allowed).is_err() {
            return false;
        }
    }
    if crate::ensure_rule_variables(rule).is_err() {
        return false;
    }
    let mut combined = existing_rules.to_vec();
    combined.push(rule.clone());
    crate::slg::check_stratified(&combined).is_ok()
}

fn evaluate_program(
    background: &[crate::Atom],
    rules: &[crate::Rule],
    positives: &[crate::Atom],
    negatives: &[crate::Atom],
    budget: InductionBudget,
    remaining_steps: u64,
) -> EvalSummary {
    let db = crate::slg::ProgramDb::from_atoms_and_rules(background, rules);
    let control = crate::process::WorkerControl::new();
    let mut steps_used = 0_u64;
    let mut hit_budget = false;

    // Check negative examples first so falsifying candidates fail fast.
    let mut negative_falsified = 0_u32;
    for neg in negatives {
        let step_cap = remaining_steps
            .saturating_sub(steps_used)
            .min(budget.per_goal_steps);
        if step_cap == 0 {
            hit_budget = true;
            break;
        }
        let mut engine = crate::slg::Engine::new(&db, budget.term_profile, step_cap, &control);
        match engine.evaluate_goal(neg) {
            Ok(answers) => {
                steps_used = steps_used.saturating_add(engine.budget.used().max(1));
                if !answers.is_empty() {
                    negative_falsified = negative_falsified.saturating_add(1);
                    return EvalSummary {
                        covered_positives: Vec::new(),
                        negative_falsified,
                        steps_used,
                        hit_budget: false,
                    };
                }
            }
            Err(_) => {
                steps_used = steps_used.saturating_add(step_cap);
                hit_budget = true;
                break;
            }
        }
    }

    if hit_budget {
        return EvalSummary {
            covered_positives: Vec::new(),
            negative_falsified,
            steps_used,
            hit_budget: true,
        };
    }

    let mut covered_positives = Vec::new();
    for pos in positives {
        let step_cap = remaining_steps
            .saturating_sub(steps_used)
            .min(budget.per_goal_steps);
        if step_cap == 0 {
            hit_budget = true;
            break;
        }
        let mut engine = crate::slg::Engine::new(&db, budget.term_profile, step_cap, &control);
        match engine.evaluate_goal(pos) {
            Ok(answers) => {
                steps_used = steps_used.saturating_add(engine.budget.used().max(1));
                if !answers.is_empty() {
                    covered_positives.push(pos.clone());
                }
            }
            Err(_) => {
                steps_used = steps_used.saturating_add(step_cap);
                hit_budget = true;
                break;
            }
        }
    }

    EvalSummary {
        covered_positives,
        negative_falsified,
        steps_used,
        hit_budget,
    }
}

/// Generate bounded, deduplicated, range-restricted candidate Horn-clause bodies
/// from witnessed ground-fact paths touching uncovered positive examples.
fn generate_candidates(
    target_pred: &str,
    target_arity: u32,
    witness_facts: &[crate::Atom],
    uncovered_positives: &[crate::Atom],
    budget: InductionBudget,
) -> Vec<Vec<crate::Atom>> {
    let max_candidates = bound_u32_to_usize(budget.max_candidates_per_iteration);
    let max_body = bound_u32_to_usize(budget.max_body_literals);
    let max_seeds = bound_u32_to_usize(DEFAULT_MAX_SEEDS_PER_ITERATION);

    let mut seen_bodies: BTreeSet<Vec<crate::Atom>> = BTreeSet::new();
    let mut ordered_bodies: Vec<Vec<crate::Atom>> = Vec::new();

    for seed in uncovered_positives.iter().take(max_seeds) {
        if ordered_bodies.len() >= max_candidates {
            break;
        }
        expand_seed_candidates(
            target_pred,
            target_arity,
            seed,
            witness_facts,
            max_body,
            max_candidates,
            budget,
            &mut seen_bodies,
            &mut ordered_bodies,
        );
    }

    ordered_bodies
        .sort_by(|left, right| left.len().cmp(&right.len()).then_with(|| left.cmp(right)));
    ordered_bodies.truncate(max_candidates);
    ordered_bodies
}

#[derive(Clone)]
struct PartialClause {
    body: Vec<crate::Atom>,
    /// Ground term -> assigned clause variable name (`X0`, `X1`, `V0`, ...).
    term_to_var: BTreeMap<crate::Term, String>,
    next_existential: u32,
    used_fact_indices: BTreeSet<usize>,
}

#[allow(clippy::too_many_arguments)]
fn expand_seed_candidates(
    target_pred: &str,
    target_arity: u32,
    seed: &crate::Atom,
    witness_facts: &[crate::Atom],
    max_body: usize,
    max_candidates: usize,
    budget: InductionBudget,
    seen_bodies: &mut BTreeSet<Vec<crate::Atom>>,
    ordered_bodies: &mut Vec<Vec<crate::Atom>>,
) {
    let mut initial_map: BTreeMap<crate::Term, String> = BTreeMap::new();
    for (idx, term) in seed.terms.iter().enumerate() {
        initial_map
            .entry(term.clone())
            .or_insert_with(|| format!("X{idx}"));
    }
    let head = head_atom_for_target(target_pred, target_arity);

    let mut frontier = vec![PartialClause {
        body: Vec::new(),
        term_to_var: initial_map,
        next_existential: 0,
        used_fact_indices: BTreeSet::new(),
    }];

    for _depth in 0..max_body {
        let mut next_frontier = Vec::new();
        for partial in frontier {
            if ordered_bodies.len() >= max_candidates {
                return;
            }
            let matching_facts = collect_touching_facts(
                seed,
                target_pred,
                witness_facts,
                &partial,
                budget.recursion,
            );

            for (fact_idx, fact) in matching_facts {
                let variants = variabilize_fact(fact, &partial, budget.constants);
                for (lit_atom, next_map, next_existential) in variants {
                    if partial.body.contains(&lit_atom) {
                        continue;
                    }
                    let mut next_body = partial.body.clone();
                    next_body.push(lit_atom);
                    let mut next_used = partial.used_fact_indices.clone();
                    next_used.insert(fact_idx);

                    let normalized = canonicalize_body_clause(&head, &next_body);
                    let candidate_rule = crate::Rule {
                        id: "check".to_owned(),
                        version: RULE_VERSION.to_owned(),
                        head: head.clone(),
                        body: normalized
                            .iter()
                            .cloned()
                            .map(crate::Literal::Positive)
                            .collect(),
                    };
                    if crate::ensure_rule_variables(&candidate_rule).is_ok()
                        && seen_bodies.insert(normalized.clone())
                    {
                        ordered_bodies.push(normalized);
                        if ordered_bodies.len() >= max_candidates {
                            return;
                        }
                    }

                    if next_body.len() < max_body && next_frontier.len() < MAX_JOIN_BRANCH_PER_SEED
                    {
                        next_frontier.push(PartialClause {
                            body: next_body,
                            term_to_var: next_map,
                            next_existential,
                            used_fact_indices: next_used,
                        });
                    }
                }
            }
        }
        frontier = next_frontier;
        if frontier.is_empty() {
            break;
        }
    }
}

fn collect_touching_facts<'a>(
    seed: &crate::Atom,
    target_pred: &str,
    witness_facts: &'a [crate::Atom],
    partial: &PartialClause,
    recursion: RecursionPolicy,
) -> Vec<(usize, &'a crate::Atom)> {
    let mut out = Vec::new();
    for (idx, fact) in witness_facts.iter().enumerate() {
        if out.len() >= MAX_CANDIDATE_WITNESS_FACTS {
            break;
        }
        if partial.used_fact_indices.contains(&idx) {
            continue;
        }
        if fact == seed {
            continue;
        }
        if recursion == RecursionPolicy::Disallowed && fact.predicate == target_pred {
            continue;
        }
        let touches_active = fact
            .terms
            .iter()
            .any(|term| partial.term_to_var.contains_key(term));
        if touches_active {
            out.push((idx, fact));
        }
    }
    out
}

/// Produce bounded variabilizations of `fact` against the active term map:
/// 1. Pure join variabilization: known terms -> existing vars, unknown terms -> fresh `V_k`.
/// 2. Optional constant-preserving variabilization (when `ConstantPolicy::Allowed`
///    and `fact` contains an unknown ground term): known terms -> existing vars,
///    unknown terms kept as ground constants (e.g. `role(X0, admin)`).
fn variabilize_fact(
    fact: &crate::Atom,
    partial: &PartialClause,
    constants: ConstantPolicy,
) -> Vec<(crate::Atom, BTreeMap<crate::Term, String>, u32)> {
    let mut variants = Vec::new();

    // Variant A: promote unknown ground terms to fresh existential join variables `V_k`.
    let mut join_map = partial.term_to_var.clone();
    let mut next_ex = partial.next_existential;
    let mut join_terms = Vec::with_capacity(fact.terms.len());
    let mut has_unknown_term = false;
    for term in &fact.terms {
        if let Some(var) = join_map.get(term) {
            join_terms.push(crate::Term::Variable(var.clone()));
        } else {
            has_unknown_term = true;
            let fresh = format!("V{next_ex}");
            next_ex = next_ex.saturating_add(1);
            join_map.insert(term.clone(), fresh.clone());
            join_terms.push(crate::Term::Variable(fresh));
        }
    }
    variants.push((
        crate::Atom {
            predicate: fact.predicate.clone(),
            terms: join_terms,
        },
        join_map,
        next_ex,
    ));

    // Variant B: keep unknown ground terms as constants (if enabled and distinct).
    if constants == ConstantPolicy::Allowed && has_unknown_term {
        let mut const_terms = Vec::with_capacity(fact.terms.len());
        for term in &fact.terms {
            if let Some(var) = partial.term_to_var.get(term) {
                const_terms.push(crate::Term::Variable(var.clone()));
            } else {
                const_terms.push(term.clone());
            }
        }
        variants.push((
            crate::Atom {
                predicate: fact.predicate.clone(),
                terms: const_terms,
            },
            partial.term_to_var.clone(),
            partial.next_existential,
        ));
    }

    variants
}

/// Canonicalize existential variable names (`V0`, `V1`, ...) in body traversal
/// order and sort body atoms deterministically so equivalent clauses deduplicate.
fn canonicalize_body_clause(head: &crate::Atom, body: &[crate::Atom]) -> Vec<crate::Atom> {
    let mut sorted = body.to_vec();
    sorted.sort();
    let head_vars: BTreeSet<String> = head
        .terms
        .iter()
        .filter_map(|term| {
            if let crate::Term::Variable(name) = term {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();
    let mut rename: BTreeMap<String, String> = BTreeMap::new();
    let mut next_idx = 0_u32;

    let mut canonical = Vec::with_capacity(sorted.len());
    for atom in sorted {
        let mut terms = Vec::with_capacity(atom.terms.len());
        for term in atom.terms {
            if let crate::Term::Variable(name) = term {
                if head_vars.contains(&name) {
                    terms.push(crate::Term::Variable(name));
                } else {
                    let mapped = rename
                        .entry(name)
                        .or_insert_with(|| {
                            let label = format!("V{next_idx}");
                            next_idx = next_idx.saturating_add(1);
                            label
                        })
                        .clone();
                    terms.push(crate::Term::Variable(mapped));
                }
            } else {
                terms.push(term);
            }
        }
        canonical.push(crate::Atom {
            predicate: atom.predicate,
            terms,
        });
    }
    canonical
}

fn is_better_candidate(candidate: &ScoredCandidate, current: Option<&ScoredCandidate>) -> bool {
    let Some(best) = current else {
        return true;
    };
    let cand_key = candidate_rank_key(candidate);
    let best_key = candidate_rank_key(best);
    cand_key > best_key
}

/// Higher is better: maximize newly covered positives, then total covered
/// positives, then prefer fewer body literals (MDL simplicity), then fewer
/// ground constants (generalization), then deterministic lexicographic order.
fn candidate_rank_key(
    candidate: &ScoredCandidate,
) -> (
    usize,
    usize,
    std::cmp::Reverse<usize>,
    std::cmp::Reverse<usize>,
    std::cmp::Reverse<Vec<crate::Atom>>,
) {
    let body_atoms: Vec<crate::Atom> = candidate
        .rule
        .body
        .iter()
        .map(|lit| crate::slg::literal_atom(lit).clone())
        .collect();
    let const_count = body_atoms
        .iter()
        .flat_map(|atom| atom.terms.iter())
        .filter(|term| !matches!(term, crate::Term::Variable(_)))
        .count();
    (
        candidate.newly_covered.len(),
        candidate.covered_positives.len(),
        std::cmp::Reverse(body_atoms.len()),
        std::cmp::Reverse(const_count),
        std::cmp::Reverse(body_atoms),
    )
}

fn scaled_ratio_ppm(numerator: u128, denominator: u128) -> u128 {
    if denominator == 0 {
        return 0;
    }
    numerator
        .saturating_mul(INDUCTION_SCORE_SCALE)
        .checked_div(denominator)
        .unwrap_or(0)
        .min(INDUCTION_SCORE_SCALE)
}

fn bound_u32_to_usize(value: u32) -> usize {
    if u128::from(value) >= usize::MAX as u128 {
        usize::MAX
    } else {
        value as usize
    }
}

fn saturating_usize_to_u32(value: usize) -> u32 {
    if value as u128 >= u128::from(u32::MAX) {
        u32::MAX
    } else {
        value as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sym(name: &str) -> crate::Term {
        crate::Term::Symbol(name.to_owned())
    }

    fn atom(pred: &str, args: &[&str]) -> crate::Atom {
        crate::Atom {
            predicate: pred.to_owned(),
            terms: args.iter().map(|a| sym(a)).collect(),
        }
    }

    #[test]
    fn induces_two_hop_grandparent_join_rule_with_zero_negative_falsification() {
        let background = vec![
            atom("parent", &["alice", "bob"]),
            atom("parent", &["bob", "carol"]),
            atom("parent", &["carol", "dave"]),
            atom("parent", &["eve", "frank"]),
        ];
        let positives = vec![
            atom("grandparent", &["alice", "carol"]),
            atom("grandparent", &["bob", "dave"]),
        ];
        let negatives = vec![
            atom("grandparent", &["alice", "bob"]),
            atom("grandparent", &["bob", "carol"]),
            atom("grandparent", &["eve", "frank"]),
            atom("grandparent", &["alice", "dave"]),
        ];

        let report = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");

        assert_eq!(report.status, InductionStatus::Complete);
        assert_eq!(report.total_positive_coverage_ppm, INDUCTION_SCORE_SCALE);
        assert_eq!(report.total_negative_falsified, 0);
        assert_eq!(report.total_negative_checked, 4);
        assert_eq!(report.proposed_rules.len(), 1);
        assert_eq!(
            report.proposed_rules[0].status,
            mneme_datalog::EpistemicStatus::Proposed
        );
        assert_eq!(report.proposed_rules[0].rule.body.len(), 2);
        assert!(crate::ensure_rule_variables(&report.proposed_rules[0].rule).is_ok());
    }

    #[test]
    fn induces_recursive_ancestor_rules_iteratively_via_slg_tabling() {
        let background = vec![
            atom("parent", &["a", "b"]),
            atom("parent", &["b", "c"]),
            atom("parent", &["c", "d"]),
        ];
        let positives = vec![
            atom("ancestor", &["a", "b"]),
            atom("ancestor", &["b", "c"]),
            atom("ancestor", &["c", "d"]),
            atom("ancestor", &["a", "c"]),
            atom("ancestor", &["b", "d"]),
            atom("ancestor", &["a", "d"]),
        ];
        let negatives = vec![
            atom("ancestor", &["d", "a"]),
            atom("ancestor", &["c", "b"]),
            atom("ancestor", &["b", "a"]),
        ];

        let report = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");

        assert_eq!(report.status, InductionStatus::Complete);
        assert_eq!(report.total_positive_coverage_ppm, INDUCTION_SCORE_SCALE);
        assert_eq!(report.total_negative_falsified, 0);
        assert_eq!(report.proposed_rules.len(), 2);
        for proposed in &report.proposed_rules {
            assert_eq!(proposed.status, mneme_datalog::EpistemicStatus::Proposed);
            assert_eq!(proposed.receipt.negative_falsified, 0);
            assert!(crate::ensure_rule_variables(&proposed.rule).is_ok());
        }
    }

    #[test]
    fn induces_constant_specialized_access_rule_and_rejects_overgeneral_rules() {
        let background = vec![
            atom("role", &["alice", "admin"]),
            atom("role", &["bob", "viewer"]),
            atom("role", &["carol", "admin"]),
            atom("member", &["alice", "core"]),
            atom("member", &["bob", "core"]),
            atom("member", &["carol", "core"]),
        ];
        let positives = vec![
            atom("can_deploy", &["alice"]),
            atom("can_deploy", &["carol"]),
        ];
        let negatives = vec![atom("can_deploy", &["bob"])];

        let report = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");

        assert_eq!(report.status, InductionStatus::Complete);
        assert_eq!(report.total_negative_falsified, 0);
        assert_eq!(report.proposed_rules.len(), 1);
        assert_eq!(
            report.proposed_rules[0].status,
            mneme_datalog::EpistemicStatus::Proposed
        );
        // Must select `role(X0, admin)` rather than `member(X0, core)` which falsifies bob.
        let body_lit = crate::slg::literal_atom(&report.proposed_rules[0].rule.body[0]);
        assert_eq!(body_lit.predicate, "role");
        assert_eq!(body_lit.terms[1], sym("admin"));
    }

    #[test]
    fn fails_closed_when_every_candidate_falsifies_a_negative_or_inputs_contradict() {
        let background = vec![atom("tag", &["x", "alpha"]), atom("tag", &["y", "alpha"])];
        let positives = vec![atom("selected", &["x"])];
        let negatives = vec![atom("selected", &["y"])];

        // x and y are indistinguishable in background facts, so any general rule
        // covering selected(x) also derives selected(y) and MUST be rejected.
        let report = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");
        assert_eq!(report.status, InductionStatus::NoRuleFound);
        assert!(report.proposed_rules.is_empty());
        assert_eq!(report.total_negative_falsified, 0);

        // Contradictory positive and negative examples fail closed with error.
        let contradictory = induce_horn_rules(
            &background,
            &[atom("selected", &["x"])],
            &[atom("selected", &["x"])],
            InductionBudget::default(),
        );
        assert_eq!(contradictory, Err(InductionError::ContradictoryExamples));
    }

    #[test]
    fn induction_is_deterministic_and_rejects_forbidden_predicates() {
        let background = vec![
            atom("member", &["alice", "ops"]),
            atom("grants", &["ops", "prod"]),
            atom("member", &["bob", "dev"]),
            atom("grants", &["dev", "staging"]),
        ];
        let positives = vec![
            atom("can_access", &["alice", "prod"]),
            atom("can_access", &["bob", "staging"]),
        ];
        let negatives = vec![atom("can_access", &["bob", "prod"])];

        let run1 = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");
        let run2 = induce_horn_rules(
            &background,
            &positives,
            &negatives,
            InductionBudget::default(),
        )
        .expect("induction succeeds");
        assert_eq!(run1, run2);
        assert_eq!(run1.status, InductionStatus::Complete);
        assert_eq!(run1.proposed_rules.len(), 1);

        let forbidden = induce_horn_rules(
            &[atom("shell", &["cmd"])],
            &positives,
            &negatives,
            InductionBudget::default(),
        );
        assert!(matches!(forbidden, Err(InductionError::InvalidAtom(_))));
    }
}

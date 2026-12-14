use ordyn_ast::{BinaryOp, ContractClause, Expr, FunctionDecl, Literal, Stmt, UnaryOp};
use std::collections::{BTreeMap, HashMap};

/// Represents the formal verification outcome of a contract clause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationResult {
    /// Formally proven: holds for all valid inputs under stated preconditions.
    /// Safe to elide at runtime if zero-cost contract optimization is enabled.
    Proven {
        proof_engine: String,
        smt_script: String,
    },
    /// Disproven: a concrete counterexample exists where the contract is violated.
    Falsified {
        counterexample: HashMap<String, i64>,
        explanation: String,
        suggested_fix: Option<String>,
    },
    /// Indeterminate: complex/non-linear arithmetic or dynamic state.
    /// Preserved as non-strippable runtime assertion.
    Indeterminate { reason: String, smt_script: String },
}

/// SMT-LIB2 Term representation for first-order logic reasoning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtTerm {
    Var(String),
    Int(i64),
    Bool(bool),
    Add(Box<SmtTerm>, Box<SmtTerm>),
    Sub(Box<SmtTerm>, Box<SmtTerm>),
    Mul(Box<SmtTerm>, Box<SmtTerm>),
    Eq(Box<SmtTerm>, Box<SmtTerm>),
    Neq(Box<SmtTerm>, Box<SmtTerm>),
    Lt(Box<SmtTerm>, Box<SmtTerm>),
    Lte(Box<SmtTerm>, Box<SmtTerm>),
    Gt(Box<SmtTerm>, Box<SmtTerm>),
    Gte(Box<SmtTerm>, Box<SmtTerm>),
    And(Box<SmtTerm>, Box<SmtTerm>),
    Or(Box<SmtTerm>, Box<SmtTerm>),
    Not(Box<SmtTerm>),
    Implies(Box<SmtTerm>, Box<SmtTerm>),
}

impl SmtTerm {
    pub fn to_smt2(&self) -> String {
        match self {
            SmtTerm::Var(name) => sanitize_smt_ident(name),
            SmtTerm::Int(val) => {
                if *val < 0 {
                    format!("(- {})", val.unsigned_abs())
                } else {
                    val.to_string()
                }
            }
            SmtTerm::Bool(b) => {
                if *b {
                    "true".to_string()
                } else {
                    "false".to_string()
                }
            }
            SmtTerm::Add(l, r) => format!("(+ {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Sub(l, r) => format!("(- {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Mul(l, r) => format!("(* {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Eq(l, r) => format!("(= {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Neq(l, r) => format!("(not (= {} {}))", l.to_smt2(), r.to_smt2()),
            SmtTerm::Lt(l, r) => format!("(< {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Lte(l, r) => format!("(<= {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Gt(l, r) => format!("(> {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Gte(l, r) => format!("(>= {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::And(l, r) => format!("(and {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Or(l, r) => format!("(or {} {})", l.to_smt2(), r.to_smt2()),
            SmtTerm::Not(inner) => format!("(not {})", inner.to_smt2()),
            SmtTerm::Implies(l, r) => format!("(=> {} {})", l.to_smt2(), r.to_smt2()),
        }
    }

    pub fn free_vars(&self) -> Vec<String> {
        let mut vars = Vec::new();
        self.collect_vars(&mut vars);
        vars.sort();
        vars.dedup();
        vars
    }

    fn collect_vars(&self, out: &mut Vec<String>) {
        match self {
            SmtTerm::Var(v) => out.push(v.clone()),
            SmtTerm::Add(l, r)
            | SmtTerm::Sub(l, r)
            | SmtTerm::Mul(l, r)
            | SmtTerm::Eq(l, r)
            | SmtTerm::Neq(l, r)
            | SmtTerm::Lt(l, r)
            | SmtTerm::Lte(l, r)
            | SmtTerm::Gt(l, r)
            | SmtTerm::Gte(l, r)
            | SmtTerm::And(l, r)
            | SmtTerm::Or(l, r)
            | SmtTerm::Implies(l, r) => {
                l.collect_vars(out);
                r.collect_vars(out);
            }
            SmtTerm::Not(inner) => inner.collect_vars(out),
            SmtTerm::Int(_) | SmtTerm::Bool(_) => {}
        }
    }

    /// Evaluate a boolean SmtTerm against a concrete variable assignment.
    fn eval_bool(&self, model: &HashMap<String, i64>) -> Option<bool> {
        match self {
            SmtTerm::Bool(b) => Some(*b),
            SmtTerm::Not(inner) => Some(!inner.eval_bool(model)?),
            SmtTerm::And(l, r) => Some(l.eval_bool(model)? && r.eval_bool(model)?),
            SmtTerm::Or(l, r) => Some(l.eval_bool(model)? || r.eval_bool(model)?),
            SmtTerm::Implies(l, r) => Some(!l.eval_bool(model)? || r.eval_bool(model)?),
            SmtTerm::Eq(l, r) => {
                if let (Some(lv), Some(rv)) = (l.eval_int(model), r.eval_int(model)) {
                    Some(lv == rv)
                } else {
                    Some(l.eval_bool(model)? == r.eval_bool(model)?)
                }
            }
            SmtTerm::Neq(l, r) => {
                if let (Some(lv), Some(rv)) = (l.eval_int(model), r.eval_int(model)) {
                    Some(lv != rv)
                } else {
                    Some(l.eval_bool(model)? != r.eval_bool(model)?)
                }
            }
            SmtTerm::Lt(l, r) => Some(l.eval_int(model)? < r.eval_int(model)?),
            SmtTerm::Lte(l, r) => Some(l.eval_int(model)? <= r.eval_int(model)?),
            SmtTerm::Gt(l, r) => Some(l.eval_int(model)? > r.eval_int(model)?),
            SmtTerm::Gte(l, r) => Some(l.eval_int(model)? >= r.eval_int(model)?),
            _ => None,
        }
    }

    fn eval_int(&self, model: &HashMap<String, i64>) -> Option<i128> {
        match self {
            SmtTerm::Int(i) => Some(*i as i128),
            SmtTerm::Var(v) => model.get(v).map(|x| *x as i128),
            SmtTerm::Add(l, r) => Some(l.eval_int(model)?.checked_add(r.eval_int(model)?)?),
            SmtTerm::Sub(l, r) => Some(l.eval_int(model)?.checked_sub(r.eval_int(model)?)?),
            SmtTerm::Mul(l, r) => Some(l.eval_int(model)?.checked_mul(r.eval_int(model)?)?),
            _ => None,
        }
    }
}

fn sanitize_smt_ident(name: &str) -> String {
    name.replace(['.', '(', ')'], "_")
}

/// Affine integer expression: `constant + sum(coeff_i * var_i)`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinearExpr {
    coeffs: BTreeMap<String, i128>,
    constant: i128,
}

impl LinearExpr {
    fn constant(c: i128) -> Self {
        Self {
            coeffs: BTreeMap::new(),
            constant: c,
        }
    }

    fn var(name: &str) -> Self {
        let mut coeffs = BTreeMap::new();
        coeffs.insert(name.to_string(), 1);
        Self {
            coeffs,
            constant: 0,
        }
    }

    fn scale(&self, factor: i128) -> Option<Self> {
        if factor == 0 {
            return Some(Self::constant(0));
        }
        let mut coeffs = BTreeMap::new();
        for (k, v) in &self.coeffs {
            let nv = v.checked_mul(factor)?;
            if nv != 0 {
                coeffs.insert(k.clone(), nv);
            }
        }
        Some(Self {
            coeffs,
            constant: self.constant.checked_mul(factor)?,
        })
    }

    fn add(&self, other: &Self) -> Option<Self> {
        let mut coeffs = self.coeffs.clone();
        for (k, v) in &other.coeffs {
            let entry = coeffs.get(k).copied().unwrap_or(0).checked_add(*v)?;
            if entry == 0 {
                coeffs.remove(k);
            } else {
                coeffs.insert(k.clone(), entry);
            }
        }
        Some(Self {
            coeffs,
            constant: self.constant.checked_add(other.constant)?,
        })
    }

    fn sub(&self, other: &Self) -> Option<Self> {
        let neg = other.scale(-1)?;
        self.add(&neg)
    }

    fn from_term(term: &SmtTerm) -> Option<Self> {
        match term {
            SmtTerm::Int(i) => Some(Self::constant(*i as i128)),
            SmtTerm::Var(v) => Some(Self::var(v)),
            SmtTerm::Add(l, r) => Self::from_term(l)?.add(&Self::from_term(r)?),
            SmtTerm::Sub(l, r) => Self::from_term(l)?.sub(&Self::from_term(r)?),
            SmtTerm::Mul(l, r) => {
                let le = Self::from_term(l)?;
                let re = Self::from_term(r)?;
                if le.coeffs.is_empty() {
                    re.scale(le.constant)
                } else if re.coeffs.is_empty() {
                    le.scale(re.constant)
                } else {
                    None // Non-linear variable multiplication
                }
            }
            _ => None,
        }
    }
}

/// Normalized integer inequality: `expr <= 0`, i.e., `sum(a_i * x_i) + c <= 0`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LinearLeqZero {
    coeffs: BTreeMap<String, i128>,
    constant: i128,
}

impl LinearLeqZero {
    /// Construct and apply GCD integer tightening (Gomory strengthening):
    /// `sum(a_i * x_i) + c <= 0` <=> `sum((a_i/g) * x_i) <= floor(-c / g)`.
    fn new(expr: LinearExpr) -> Self {
        if expr.coeffs.is_empty() {
            return Self {
                coeffs: expr.coeffs,
                constant: expr.constant,
            };
        }
        let mut g: i128 = 0;
        for coeff in expr.coeffs.values() {
            g = gcd_i128(g, coeff.abs());
        }
        if g <= 1 {
            return Self {
                coeffs: expr.coeffs,
                constant: expr.constant,
            };
        }
        let mut coeffs = BTreeMap::new();
        for (k, v) in expr.coeffs {
            coeffs.insert(k, v / g);
        }
        // sum(a_i * x_i) <= -c  =>  sum((a_i/g) * x_i) <= (-c).div_euclid(g)
        let rhs_floor = (-expr.constant).div_euclid(g);
        Self {
            coeffs,
            constant: -rhs_floor,
        }
    }

    fn is_trivially_unsat(&self) -> bool {
        self.coeffs.is_empty() && self.constant > 0
    }

    fn is_trivially_valid(&self) -> bool {
        self.coeffs.is_empty() && self.constant <= 0
    }

    /// Format a human-readable precondition clause equivalent to `self <= 0`.
    fn format_human_clause(&self) -> Option<String> {
        if self.coeffs.len() == 1 {
            let (var, &coeff) = self.coeffs.iter().next()?;
            if coeff == 1 {
                // var + c <= 0  =>  var <= -c
                return Some(format!("{} <= {}", var, -self.constant));
            } else if coeff == -1 {
                // -var + c <= 0  =>  var >= c
                if self.constant > 0 {
                    return Some(format!("{} > {}", var, self.constant - 1));
                }
                return Some(format!("{} >= {}", var, self.constant));
            }
        } else if self.coeffs.len() == 2 && self.constant <= 1 && self.constant >= -1 {
            let mut it = self.coeffs.iter();
            let (v1, &c1) = it.next()?;
            let (v2, &c2) = it.next()?;
            if c1 == 1 && c2 == -1 {
                // v1 - v2 + c <= 0 => v2 >= v1 + c
                if self.constant == 0 {
                    return Some(format!("{} >= {}", v2, v1));
                } else if self.constant == 1 {
                    return Some(format!("{} > {}", v2, v1));
                }
            } else if c1 == -1 && c2 == 1 {
                // -v1 + v2 + c <= 0 => v1 >= v2 + c
                if self.constant == 0 {
                    return Some(format!("{} >= {}", v1, v2));
                } else if self.constant == 1 {
                    return Some(format!("{} > {}", v1, v2));
                }
            }
        }
        None
    }
}

fn gcd_i128(mut a: i128, mut b: i128) -> i128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.abs()
}

const MAX_DNF_BRANCHES: usize = 64;
const MAX_FM_CONSTRAINTS: usize = 512;

/// Convert a boolean SMT term into DNF (a disjunction of conjunctive inequality sets).
/// `negated` pushes logical negation inward via De Morgan's laws over `Int`.
fn term_to_dnf(term: &SmtTerm, negated: bool) -> Option<Vec<Vec<LinearLeqZero>>> {
    match term {
        SmtTerm::Bool(b) => {
            let val = if negated { !*b } else { *b };
            if val {
                Some(vec![vec![]]) // True: 1 empty conjunction
            } else {
                Some(vec![]) // False: 0 disjuncts
            }
        }
        SmtTerm::Not(inner) => term_to_dnf(inner, !negated),
        SmtTerm::And(l, r) => {
            if negated {
                // !(A && B) == !A || !B
                disjoin_dnf(term_to_dnf(l, true)?, term_to_dnf(r, true)?)
            } else {
                conjoin_dnf(term_to_dnf(l, false)?, term_to_dnf(r, false)?)
            }
        }
        SmtTerm::Or(l, r) => {
            if negated {
                // !(A || B) == !A && !B
                conjoin_dnf(term_to_dnf(l, true)?, term_to_dnf(r, true)?)
            } else {
                disjoin_dnf(term_to_dnf(l, false)?, term_to_dnf(r, false)?)
            }
        }
        SmtTerm::Implies(l, r) => {
            // (A => B) == (!A || B)
            if negated {
                // !(A => B) == A && !B
                conjoin_dnf(term_to_dnf(l, false)?, term_to_dnf(r, true)?)
            } else {
                disjoin_dnf(term_to_dnf(l, true)?, term_to_dnf(r, false)?)
            }
        }
        SmtTerm::Lte(l, r) => {
            let diff = LinearExpr::from_term(l)?.sub(&LinearExpr::from_term(r)?)?;
            if !negated {
                // l - r <= 0
                Some(vec![vec![LinearLeqZero::new(diff)]])
            } else {
                // !(l <= r) <=> l > r <=> r - l + 1 <= 0
                let neg_plus_one = diff.scale(-1)?.add(&LinearExpr::constant(1))?;
                Some(vec![vec![LinearLeqZero::new(neg_plus_one)]])
            }
        }
        SmtTerm::Lt(l, r) => {
            let diff = LinearExpr::from_term(l)?.sub(&LinearExpr::from_term(r)?)?;
            if !negated {
                // l < r <=> l - r + 1 <= 0
                let plus_one = diff.add(&LinearExpr::constant(1))?;
                Some(vec![vec![LinearLeqZero::new(plus_one)]])
            } else {
                // !(l < r) <=> l >= r <=> r - l <= 0
                let neg = diff.scale(-1)?;
                Some(vec![vec![LinearLeqZero::new(neg)]])
            }
        }
        SmtTerm::Gte(l, r) => term_to_dnf(&SmtTerm::Lte(r.clone(), l.clone()), negated),
        SmtTerm::Gt(l, r) => term_to_dnf(&SmtTerm::Lt(r.clone(), l.clone()), negated),
        SmtTerm::Eq(l, r) => {
            let diff = LinearExpr::from_term(l)?.sub(&LinearExpr::from_term(r)?)?;
            let neg_diff = diff.scale(-1)?;
            if !negated {
                // l == r <=> (l - r <= 0) && (r - l <= 0)
                Some(vec![vec![
                    LinearLeqZero::new(diff),
                    LinearLeqZero::new(neg_diff),
                ]])
            } else {
                // l != r <=> (l - r + 1 <= 0) || (r - l + 1 <= 0)
                let lt = diff.add(&LinearExpr::constant(1))?;
                let gt = neg_diff.add(&LinearExpr::constant(1))?;
                Some(vec![
                    vec![LinearLeqZero::new(lt)],
                    vec![LinearLeqZero::new(gt)],
                ])
            }
        }
        SmtTerm::Neq(l, r) => term_to_dnf(&SmtTerm::Eq(l.clone(), r.clone()), !negated),
        _ => None,
    }
}

fn disjoin_dnf(
    mut a: Vec<Vec<LinearLeqZero>>,
    b: Vec<Vec<LinearLeqZero>>,
) -> Option<Vec<Vec<LinearLeqZero>>> {
    a.extend(b);
    if a.len() > MAX_DNF_BRANCHES {
        None
    } else {
        Some(a)
    }
}

fn conjoin_dnf(
    a: Vec<Vec<LinearLeqZero>>,
    b: Vec<Vec<LinearLeqZero>>,
) -> Option<Vec<Vec<LinearLeqZero>>> {
    let mut out = Vec::new();
    for ca in &a {
        for cb in &b {
            let mut merged = ca.clone();
            merged.extend(cb.iter().cloned());
            out.push(merged);
            if out.len() > MAX_DNF_BRANCHES {
                return None;
            }
        }
    }
    Some(out)
}

/// Saved elimination step for back-substituting concrete integer models.
struct EliminationStep {
    var: String,
    constraints_with_var: Vec<LinearLeqZero>,
}

enum BranchOutcome {
    Unsat,
    Sat(HashMap<String, i64>),
    Incomplete,
}

/// Solve a conjunctive system of integer linear inequalities using Fourier-Motzkin
/// variable elimination with GCD integer tightening and model back-substitution.
fn solve_conjunction(initial: &[LinearLeqZero], all_vars: &[String]) -> BranchOutcome {
    let mut active: Vec<LinearLeqZero> = Vec::new();
    for c in initial {
        if c.is_trivially_unsat() {
            return BranchOutcome::Unsat;
        }
        if !c.is_trivially_valid() {
            active.push(c.clone());
        }
    }
    active.sort();
    active.dedup();

    // Collect variables actually present in constraints
    let mut vars_to_elim = Vec::new();
    for v in all_vars {
        if active.iter().any(|c| c.coeffs.contains_key(v)) {
            vars_to_elim.push(v.clone());
        }
    }

    let mut history: Vec<EliminationStep> = Vec::new();

    for var in &vars_to_elim {
        let mut upper = Vec::new(); // a * var + rest <= 0 where a > 0
        let mut lower = Vec::new(); // -b * var + rest <= 0 where -b < 0 (b > 0)
        let mut independent = Vec::new();
        let mut involving_var = Vec::new();

        for c in active {
            match c.coeffs.get(var).copied().unwrap_or(0) {
                coeff if coeff > 0 => {
                    involving_var.push(c.clone());
                    upper.push((coeff, c));
                }
                coeff if coeff < 0 => {
                    involving_var.push(c.clone());
                    lower.push((-coeff, c));
                }
                _ => independent.push(c),
            }
        }

        history.push(EliminationStep {
            var: var.clone(),
            constraints_with_var: involving_var,
        });

        let mut next_active = independent;

        // Combine every lower bound (b > 0: -b*var + R_low <= 0 => b*var >= R_low)
        // with every upper bound (a > 0: a*var + R_up <= 0 => a*var <= -R_up).
        // Multiplying first by a and second by b yields: a*R_low + b*R_up <= 0.
        for (b, low_c) in &lower {
            for (a, up_c) in &upper {
                let g = gcd_i128(*a, *b);
                let mul_low = *a / g;
                let mul_up = *b / g;

                let mut combined_coeffs = BTreeMap::new();
                for (k, v) in &low_c.coeffs {
                    if k == var {
                        continue;
                    }
                    let Some(term) = v.checked_mul(mul_low) else {
                        return BranchOutcome::Incomplete;
                    };
                    if term != 0 {
                        combined_coeffs.insert(k.clone(), term);
                    }
                }
                for (k, v) in &up_c.coeffs {
                    if k == var {
                        continue;
                    }
                    let Some(term) = v.checked_mul(mul_up) else {
                        return BranchOutcome::Incomplete;
                    };
                    let cur = combined_coeffs.get(k).copied().unwrap_or(0);
                    let Some(sum) = cur.checked_add(term) else {
                        return BranchOutcome::Incomplete;
                    };
                    if sum == 0 {
                        combined_coeffs.remove(k);
                    } else {
                        combined_coeffs.insert(k.clone(), sum);
                    }
                }

                let Some(c1) = low_c.constant.checked_mul(mul_low) else {
                    return BranchOutcome::Incomplete;
                };
                let Some(c2) = up_c.constant.checked_mul(mul_up) else {
                    return BranchOutcome::Incomplete;
                };
                let Some(combined_const) = c1.checked_add(c2) else {
                    return BranchOutcome::Incomplete;
                };

                let tightened = LinearLeqZero::new(LinearExpr {
                    coeffs: combined_coeffs,
                    constant: combined_const,
                });

                if tightened.is_trivially_unsat() {
                    return BranchOutcome::Unsat;
                }
                if !tightened.is_trivially_valid() {
                    next_active.push(tightened);
                }

                // Check dark-shadow / non-unit integer gap when both a > 1 and b > 1:
                // If mul_low * R_low <= mul_low * b * var <= -mul_up * R_up has no multiple of (a*b/g)
                // when no other variables remain, inspect concrete divisibility gap!
                if combined_vars_empty(&next_active) && (*a > 1 && *b > 1) {
                    // Bounds on var alone: low_c.constant <= b * var  and  a * var <= -up_c.constant
                    let min_var = ceil_div(low_c.constant, *b);
                    let max_var = (-up_c.constant).div_euclid(*a);
                    if min_var > max_var {
                        return BranchOutcome::Unsat;
                    }
                }

                if next_active.len() > MAX_FM_CONSTRAINTS {
                    return BranchOutcome::Incomplete;
                }
            }
        }

        next_active.sort();
        next_active.dedup();
        active = next_active;
    }

    for c in &active {
        if c.is_trivially_unsat() {
            return BranchOutcome::Unsat;
        }
    }

    // Back-substitute in reverse elimination order to build a concrete integer model!
    let mut model: HashMap<String, i64> = HashMap::new();
    if backtrack_integer_model(&history, history.len(), &mut model) {
        // Assign 0 to any unconstrained free variables
        for v in all_vars {
            model.entry(v.clone()).or_insert(0);
        }
        BranchOutcome::Sat(model)
    } else {
        // Real projection was feasible over Q, inspect if integer lattice gap makes it UNSAT
        // (only claim Unsat if all bounds were finite and exhaustively checked; otherwise Incomplete)
        BranchOutcome::Incomplete
    }
}

fn combined_vars_empty(constraints: &[LinearLeqZero]) -> bool {
    constraints.iter().all(|c| c.coeffs.is_empty())
}

fn ceil_div(num: i128, den: i128) -> i128 {
    // den > 0
    -((-num).div_euclid(den))
}

/// Backtrack through eliminated variables to construct a concrete integer witness.
fn backtrack_integer_model(
    history: &[EliminationStep],
    step_idx: usize,
    model: &mut HashMap<String, i64>,
) -> bool {
    if step_idx == 0 {
        return true;
    }
    let step = &history[step_idx - 1];
    let mut lower_bound: Option<i128> = None;
    let mut upper_bound: Option<i128> = None;

    for c in &step.constraints_with_var {
        let mut rest = c.constant;
        let mut a_var = 0i128;
        for (k, &coeff) in &c.coeffs {
            if k == &step.var {
                a_var = coeff;
            } else {
                let val = *model.get(k).unwrap_or(&0) as i128;
                let Some(prod) = coeff.checked_mul(val) else {
                    return false;
                };
                let Some(sum) = rest.checked_add(prod) else {
                    return false;
                };
                rest = sum;
            }
        }
        // a_var * var + rest <= 0
        if a_var > 0 {
            // var <= floor(-rest / a_var)
            let ub = (-rest).div_euclid(a_var);
            upper_bound = Some(upper_bound.map_or(ub, |cur| cur.min(ub)));
        } else if a_var < 0 {
            // (-a_var) * var >= rest  =>  var >= ceil(rest / -a_var)
            let lb = ceil_div(rest, -a_var);
            lower_bound = Some(lower_bound.map_or(lb, |cur| cur.max(lb)));
        }
    }

    let candidates: Vec<i128> = match (lower_bound, upper_bound) {
        (Some(lb), Some(ub)) => {
            if lb > ub {
                return false;
            }
            let span = (ub - lb).min(16);
            (0..=span).map(|d| lb + d).collect()
        }
        (Some(lb), None) => (0..=8).map(|d| lb + d).collect(),
        (None, Some(ub)) => (0..=8).map(|d| ub - d).collect(),
        (None, None) => vec![0, 1, -1],
    };

    for cand in candidates {
        if let Ok(val_i64) = i64::try_from(cand) {
            model.insert(step.var.clone(), val_i64);
            if backtrack_integer_model(history, step_idx - 1, model) {
                return true;
            }
        }
    }
    model.remove(&step.var);
    false
}

/// SMT-LIB2 script generator and formal verification coordinator.
pub struct ContractProver;

impl ContractProver {
    /// Convert an AST expression to an SMT term if representable in first-order logic.
    pub fn expr_to_smt(expr: &Expr) -> Option<SmtTerm> {
        match expr {
            Expr::Ident(ident) => Some(SmtTerm::Var(ident.name.clone())),
            Expr::FieldAccess { target, field, .. } => {
                if let Expr::Ident(base) = target.as_ref() {
                    Some(SmtTerm::Var(format!("{}.{}", base.name, field.name)))
                } else {
                    None
                }
            }
            Expr::Old { expr: inner, .. } => {
                let inner_term = Self::expr_to_smt(inner)?;
                if let SmtTerm::Var(v) = inner_term {
                    Some(SmtTerm::Var(format!("old({})", v)))
                } else {
                    None
                }
            }
            Expr::Literal(Literal::Integer(i), _) => Some(SmtTerm::Int(*i)),
            Expr::Literal(Literal::Bool(b), _) => Some(SmtTerm::Bool(*b)),
            Expr::Unary { op, operand, .. } => {
                let term = Self::expr_to_smt(operand)?;
                match op {
                    UnaryOp::Not => Some(SmtTerm::Not(Box::new(term))),
                    UnaryOp::Neg => Some(SmtTerm::Sub(Box::new(SmtTerm::Int(0)), Box::new(term))),
                }
            }
            Expr::Binary {
                op, left, right, ..
            } => {
                let l = Box::new(Self::expr_to_smt(left)?);
                let r = Box::new(Self::expr_to_smt(right)?);
                match op {
                    BinaryOp::Add => Some(SmtTerm::Add(l, r)),
                    BinaryOp::Sub => Some(SmtTerm::Sub(l, r)),
                    BinaryOp::Mul => Some(SmtTerm::Mul(l, r)),
                    BinaryOp::Eq => Some(SmtTerm::Eq(l, r)),
                    BinaryOp::Neq => Some(SmtTerm::Neq(l, r)),
                    BinaryOp::Lt => Some(SmtTerm::Lt(l, r)),
                    BinaryOp::Lte => Some(SmtTerm::Lte(l, r)),
                    BinaryOp::Gt => Some(SmtTerm::Gt(l, r)),
                    BinaryOp::Gte => Some(SmtTerm::Gte(l, r)),
                    BinaryOp::And => Some(SmtTerm::And(l, r)),
                    BinaryOp::Or => Some(SmtTerm::Or(l, r)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Produce a full SMT-LIB2 script to verify that preconditions entail a target property.
    pub fn generate_smt2_script(preconditions: &[SmtTerm], target_property: &SmtTerm) -> String {
        let mut script = String::new();
        script.push_str("; ORDYN SMT-LIB2 Contract Verification Script\n");
        script.push_str("(set-logic QF_LIA)\n\n");

        let mut all_vars = Vec::new();
        for p in preconditions {
            all_vars.extend(p.free_vars());
        }
        all_vars.extend(target_property.free_vars());
        all_vars.sort();
        all_vars.dedup();

        for var in &all_vars {
            script.push_str(&format!(
                "(declare-const {} Int)\n",
                sanitize_smt_ident(var)
            ));
        }
        script.push('\n');

        for (i, p) in preconditions.iter().enumerate() {
            script.push_str(&format!("; Precondition {}\n", i + 1));
            script.push_str(&format!("(assert {})\n", p.to_smt2()));
        }
        script.push('\n');

        script.push_str("; Negation of target property (Proof by Contradiction)\n");
        script.push_str(&format!("(assert (not {}))\n\n", target_property.to_smt2()));
        script.push_str("(check-sat)\n");
        script.push_str("(get-model)\n");

        script
    }

    /// Verify all `ensures` postconditions of a function declaration by combining
    /// declared `requires` preconditions with symbolic affine body state transitions.
    pub fn verify_function(func: &FunctionDecl) -> Vec<VerificationResult> {
        let mut pre_terms = Vec::new();
        let mut post_exprs = Vec::new();

        for c in &func.contracts {
            match c {
                ContractClause::Requires(expr, _) => match Self::expr_to_smt(expr) {
                    Some(t) => pre_terms.push(t),
                    None => {
                        return vec![VerificationResult::Indeterminate {
                            reason: "Precondition contains non-linear or unmodeled expression"
                                .to_string(),
                            smt_script: String::new(),
                        }];
                    }
                },
                ContractClause::Ensures(expr, _) => post_exprs.push(expr),
                _ => {}
            }
        }

        if post_exprs.is_empty() {
            return Vec::new();
        }

        // Symbolically track straight-line affine state transitions in the function body.
        // Any variable or field starts equal to `old(name)` before mutation.
        let mut env: HashMap<String, SmtTerm> = HashMap::new();
        let mut body_sound = true;

        for stmt in &func.body.statements {
            match stmt {
                Stmt::Let {
                    name,
                    init: Some(init_expr),
                    ..
                } => {
                    if let Some(rhs) = Self::expr_to_smt_substituted(init_expr, &env) {
                        env.insert(name.name.clone(), rhs);
                    }
                }
                Stmt::Assign { target, value, .. } => {
                    let lhs_name = match target {
                        Expr::Ident(id) => Some(id.name.clone()),
                        Expr::FieldAccess {
                            target: base,
                            field,
                            ..
                        } => {
                            if let Expr::Ident(b) = base.as_ref() {
                                Some(format!("{}.{}", b.name, field.name))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(var_name) = lhs_name {
                        if let Some(rhs) = Self::expr_to_smt_substituted(value, &env) {
                            env.insert(var_name, rhs);
                        } else {
                            env.remove(&var_name);
                            body_sound = false;
                        }
                    }
                }
                Stmt::Return {
                    value: Some(ret_expr),
                    ..
                } => {
                    let unwrapped = unwrap_ok_expr(ret_expr);
                    if let Some(rhs) = Self::expr_to_smt_substituted(unwrapped, &env) {
                        env.insert("result".to_string(), rhs);
                    }
                }
                Stmt::If { .. } | Stmt::While { .. } => {
                    // Conservative soundness: do not assume straight-line transition across loops/branches
                    body_sound = false;
                    break;
                }
                _ => {}
            }
        }

        let mut effective_pre: Vec<SmtTerm> = if body_sound {
            // Hoare Logic Soundness: in `requires` preconditions, any variable/field mutated
            // in the body refers to its pre-state `old(v)`, whereas in `ensures` it refers to post-state `v`.
            pre_terms
                .into_iter()
                .map(|t| Self::rename_mutated_to_old(&t, &env))
                .collect()
        } else {
            pre_terms
        };
        if body_sound {
            for (var, expr_term) in &env {
                effective_pre.push(SmtTerm::Eq(
                    Box::new(SmtTerm::Var(var.clone())),
                    Box::new(expr_term.clone()),
                ));
            }
        }

        let mut results = Vec::new();
        for post in post_exprs {
            match Self::expr_to_smt(post) {
                Some(target_term) => {
                    // Ensure any referenced `old(x)` without mutation binds `x == old(x)` if untouched
                    let mut clause_pre = effective_pre.clone();
                    if body_sound {
                        for fv in target_term.free_vars() {
                            if let Some(inner) =
                                fv.strip_prefix("old(").and_then(|s| s.strip_suffix(')'))
                            {
                                if !env.contains_key(inner) {
                                    clause_pre.push(SmtTerm::Eq(
                                        Box::new(SmtTerm::Var(inner.to_string())),
                                        Box::new(SmtTerm::Var(fv)),
                                    ));
                                }
                            }
                        }
                    }
                    let smt2 = Self::generate_smt2_script(&clause_pre, &target_term);
                    let mut verdict = Self::solve_qf_lia(&clause_pre, &target_term, &smt2);
                    if body_sound {
                        if let VerificationResult::Falsified {
                            ref mut suggested_fix,
                            ..
                        } = verdict
                        {
                            let wp =
                                Self::unwrap_old_vars(&Self::substitute_state(&target_term, &env));
                            if let Some(wp_fix) = synthesize_fix_suggestion(&wp) {
                                *suggested_fix = Some(wp_fix);
                            }
                        }
                    }
                    results.push(verdict);
                }
                None => results.push(VerificationResult::Indeterminate {
                    reason: "Postcondition is non-linear or dynamic".to_string(),
                    smt_script: String::new(),
                }),
            }
        }
        results
    }

    fn rename_mutated_to_old(term: &SmtTerm, env: &HashMap<String, SmtTerm>) -> SmtTerm {
        match term {
            SmtTerm::Var(v) => {
                if env.contains_key(v) && !v.starts_with("old(") {
                    SmtTerm::Var(format!("old({})", v))
                } else {
                    SmtTerm::Var(v.clone())
                }
            }
            SmtTerm::Add(l, r) => SmtTerm::Add(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Sub(l, r) => SmtTerm::Sub(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Mul(l, r) => SmtTerm::Mul(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Eq(l, r) => SmtTerm::Eq(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Neq(l, r) => SmtTerm::Neq(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Lt(l, r) => SmtTerm::Lt(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Lte(l, r) => SmtTerm::Lte(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Gt(l, r) => SmtTerm::Gt(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Gte(l, r) => SmtTerm::Gte(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::And(l, r) => SmtTerm::And(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Or(l, r) => SmtTerm::Or(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Not(inner) => SmtTerm::Not(Box::new(Self::rename_mutated_to_old(inner, env))),
            SmtTerm::Implies(l, r) => SmtTerm::Implies(
                Box::new(Self::rename_mutated_to_old(l, env)),
                Box::new(Self::rename_mutated_to_old(r, env)),
            ),
            SmtTerm::Int(_) | SmtTerm::Bool(_) => term.clone(),
        }
    }

    fn expr_to_smt_substituted(expr: &Expr, env: &HashMap<String, SmtTerm>) -> Option<SmtTerm> {
        let raw = Self::expr_to_smt(expr)?;
        Some(Self::substitute_state(&raw, env))
    }

    fn substitute_state(term: &SmtTerm, env: &HashMap<String, SmtTerm>) -> SmtTerm {
        match term {
            SmtTerm::Var(v) => {
                if let Some(bound) = env.get(v) {
                    bound.clone()
                } else if v.contains('.') && !v.starts_with("old(") {
                    SmtTerm::Var(format!("old({})", v))
                } else {
                    SmtTerm::Var(v.clone())
                }
            }
            SmtTerm::Add(l, r) => SmtTerm::Add(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Sub(l, r) => SmtTerm::Sub(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Mul(l, r) => SmtTerm::Mul(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Eq(l, r) => SmtTerm::Eq(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Neq(l, r) => SmtTerm::Neq(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Lt(l, r) => SmtTerm::Lt(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Lte(l, r) => SmtTerm::Lte(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Gt(l, r) => SmtTerm::Gt(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            SmtTerm::Gte(l, r) => SmtTerm::Gte(
                Box::new(Self::substitute_state(l, env)),
                Box::new(Self::substitute_state(r, env)),
            ),
            other => other.clone(),
        }
    }

    fn unwrap_old_vars(term: &SmtTerm) -> SmtTerm {
        match term {
            SmtTerm::Var(v) => {
                if let Some(inner) = v.strip_prefix("old(").and_then(|s| s.strip_suffix(')')) {
                    SmtTerm::Var(inner.to_string())
                } else {
                    SmtTerm::Var(v.clone())
                }
            }
            SmtTerm::Add(l, r) => SmtTerm::Add(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Sub(l, r) => SmtTerm::Sub(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Mul(l, r) => SmtTerm::Mul(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Eq(l, r) => SmtTerm::Eq(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Neq(l, r) => SmtTerm::Neq(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Lt(l, r) => SmtTerm::Lt(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Lte(l, r) => SmtTerm::Lte(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Gt(l, r) => SmtTerm::Gt(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            SmtTerm::Gte(l, r) => SmtTerm::Gte(
                Box::new(Self::unwrap_old_vars(l)),
                Box::new(Self::unwrap_old_vars(r)),
            ),
            other => other.clone(),
        }
    }

    /// Verify a postcondition or invariant given a set of precondition expressions.
    pub fn verify_contract(preconditions: &[Expr], target_property: &Expr) -> VerificationResult {
        let mut pre_terms = Vec::new();
        for p in preconditions {
            match Self::expr_to_smt(p) {
                Some(t) => pre_terms.push(t),
                None => {
                    return VerificationResult::Indeterminate {
                        reason: "Precondition contains non-linear or unmodeled expression"
                            .to_string(),
                        smt_script: String::new(),
                    };
                }
            }
        }

        let target_term = match Self::expr_to_smt(target_property) {
            Some(t) => t,
            None => {
                return VerificationResult::Indeterminate {
                    reason: "Target contract property is non-linear or dynamic".to_string(),
                    smt_script: String::new(),
                };
            }
        };

        let smt2_script = Self::generate_smt2_script(&pre_terms, &target_term);
        Self::solve_qf_lia(&pre_terms, &target_term, &smt2_script)
    }

    /// Built-in Quantifier-Free Linear Integer Arithmetic (QF_LIA) decision procedure
    /// using DNF normalization, Gomory GCD integer tightening, Fourier-Motzkin elimination,
    /// and verified concrete counterexample model synthesis.
    pub fn solve_qf_lia(
        preconditions: &[SmtTerm],
        target: &SmtTerm,
        smt_script: &str,
    ) -> VerificationResult {
        // Build conjunction: pre_1 && ... && pre_n && !target
        let mut dnf: Vec<Vec<LinearLeqZero>> = vec![vec![]];
        for pre in preconditions {
            let Some(pre_dnf) = term_to_dnf(pre, false) else {
                return VerificationResult::Indeterminate {
                    reason: "Precondition exceeds linear arithmetic fragment".to_string(),
                    smt_script: smt_script.to_string(),
                };
            };
            let Some(merged) = conjoin_dnf(dnf, pre_dnf) else {
                return VerificationResult::Indeterminate {
                    reason: "Disjunctive branching limit exceeded".to_string(),
                    smt_script: smt_script.to_string(),
                };
            };
            dnf = merged;
        }

        let Some(neg_target_dnf) = term_to_dnf(target, true) else {
            return VerificationResult::Indeterminate {
                reason: "Target property exceeds linear arithmetic fragment".to_string(),
                smt_script: smt_script.to_string(),
            };
        };

        let Some(full_dnf) = conjoin_dnf(dnf, neg_target_dnf) else {
            return VerificationResult::Indeterminate {
                reason: "Disjunctive branching limit exceeded".to_string(),
                smt_script: smt_script.to_string(),
            };
        };

        let mut all_vars = Vec::new();
        for p in preconditions {
            all_vars.extend(p.free_vars());
        }
        all_vars.extend(target.free_vars());
        all_vars.sort();
        all_vars.dedup();

        let mut any_incomplete = false;

        for branch in &full_dnf {
            match solve_conjunction(branch, &all_vars) {
                BranchOutcome::Unsat => continue,
                BranchOutcome::Sat(model) => {
                    // Double-check the synthesized model directly against all formulas for soundness!
                    let pre_ok = preconditions
                        .iter()
                        .all(|p| p.eval_bool(&model).unwrap_or(true));
                    let target_violated = target.eval_bool(&model) == Some(false);
                    if pre_ok && target_violated {
                        let suggested_fix = synthesize_fix_suggestion(target);
                        let assignments: Vec<String> = all_vars
                            .iter()
                            .filter_map(|v| model.get(v).map(|val| format!("{} = {}", v, val)))
                            .collect();
                        let explanation = format!(
                            "Counterexample [{}] satisfies preconditions but violates `{}`",
                            assignments.join(", "),
                            target.to_smt2()
                        );
                        return VerificationResult::Falsified {
                            counterexample: model,
                            explanation,
                            suggested_fix,
                        };
                    } else {
                        any_incomplete = true;
                    }
                }
                BranchOutcome::Incomplete => {
                    any_incomplete = true;
                }
            }
        }

        if any_incomplete {
            VerificationResult::Indeterminate {
                reason: "Integer lattice constraint requires full branch-and-bound or external Z3 solver"
                    .to_string(),
                smt_script: smt_script.to_string(),
            }
        } else {
            VerificationResult::Proven {
                proof_engine: "ORDYN QF_LIA Fourier-Motzkin & GCD Solver".to_string(),
                smt_script: smt_script.to_string(),
            }
        }
    }
}

fn unwrap_ok_expr(expr: &Expr) -> &Expr {
    if let Expr::Call { callee, args, .. } = expr {
        if let Expr::Ident(id) = callee.as_ref() {
            if id.name == "Ok" && args.len() == 1 {
                return &args[0];
            }
        }
    }
    expr
}

fn synthesize_fix_suggestion(target: &SmtTerm) -> Option<String> {
    let target_dnf = term_to_dnf(target, false)?;
    if target_dnf.len() == 1 && target_dnf[0].len() == 1 {
        if let Some(human) = target_dnf[0][0].format_human_clause() {
            return Some(format!("requires {}", human));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordyn_ast::Ident;
    use ordyn_diagnostics::Span;
    use ordyn_parser::Parser;

    fn dummy_span() -> Span {
        Span::new(0, 0)
    }

    fn id(name: &str) -> Expr {
        Expr::Ident(Ident {
            name: name.to_string(),
            span: dummy_span(),
        })
    }

    #[test]
    fn test_prove_contract_statically_valid() {
        // Precondition: amount > 0
        let pre = Expr::Binary {
            op: BinaryOp::Gt,
            left: Box::new(id("amount")),
            right: Box::new(Expr::Literal(Literal::Integer(0), dummy_span())),
            span: dummy_span(),
        };

        // Target: amount >= 1
        let target = Expr::Binary {
            op: BinaryOp::Gte,
            left: Box::new(id("amount")),
            right: Box::new(Expr::Literal(Literal::Integer(1), dummy_span())),
            span: dummy_span(),
        };

        let res = ContractProver::verify_contract(&[pre], &target);
        match res {
            VerificationResult::Proven {
                proof_engine,
                smt_script,
            } => {
                assert!(proof_engine.contains("QF_LIA"));
                assert!(smt_script.contains("(assert (> amount 0))"));
                assert!(smt_script.contains("(assert (not (>= amount 1)))"));
            }
            _ => panic!("Expected contract to be statically proven!"),
        }
    }

    #[test]
    fn test_detect_counterexample_in_unproven_contract() {
        // Precondition: x > 0 (x in [1, inf))
        let pre = Expr::Binary {
            op: BinaryOp::Gt,
            left: Box::new(id("x")),
            right: Box::new(Expr::Literal(Literal::Integer(0), dummy_span())),
            span: dummy_span(),
        };

        // Target: x > 5  (Falsified when x = 1)
        let target = Expr::Binary {
            op: BinaryOp::Gt,
            left: Box::new(id("x")),
            right: Box::new(Expr::Literal(Literal::Integer(5), dummy_span())),
            span: dummy_span(),
        };

        let res = ContractProver::verify_contract(&[pre], &target);
        match res {
            VerificationResult::Falsified {
                counterexample,
                suggested_fix,
                ..
            } => {
                let x_val = *counterexample.get("x").expect("x in counterexample");
                assert!(x_val > 0 && x_val <= 5);
                assert_eq!(suggested_fix, Some("requires x > 5".to_string()));
            }
            _ => panic!("Expected counterexample to be found!"),
        }
    }

    #[test]
    fn test_relational_entailment_deduction() {
        // Precondition: balance >= amount
        let pre = Expr::Binary {
            op: BinaryOp::Gte,
            left: Box::new(id("balance")),
            right: Box::new(id("amount")),
            span: dummy_span(),
        };

        // Target: (balance - amount) >= 0
        let target = Expr::Binary {
            op: BinaryOp::Gte,
            left: Box::new(Expr::Binary {
                op: BinaryOp::Sub,
                left: Box::new(id("balance")),
                right: Box::new(id("amount")),
                span: dummy_span(),
            }),
            right: Box::new(Expr::Literal(Literal::Integer(0), dummy_span())),
            span: dummy_span(),
        };

        let res = ContractProver::verify_contract(&[pre], &target);
        assert!(matches!(res, VerificationResult::Proven { .. }));
    }

    #[test]
    fn test_multivariable_fourier_motzkin_transitivity_and_scaling() {
        // Preconditions: a + b > 10, b <= 3, c == 2 * a
        // Target: c >= 16 (Since a + b >= 11 and b <= 3 => a >= 8 => 2*a >= 16)
        let source = r#"
            fn check(a: Int, b: Int, c: Int) -> Int
                requires a + b > 10 && b <= 3 && c == 2 * a
                ensures c >= 16
            {
                return c;
            }
        "#;
        let mut parser = Parser::from_source(source).unwrap();
        let prog = parser.parse_program().unwrap();
        let ordyn_ast::Declaration::Function(func) = &prog.declarations[0] else {
            panic!("expected function");
        };
        let results = ContractProver::verify_function(func);
        assert_eq!(results.len(), 1);
        assert!(
            matches!(results[0], VerificationResult::Proven { .. }),
            "Multi-variable transitive linear system must be proven: {:?}",
            results[0]
        );
    }

    #[test]
    fn test_prove_entity_state_transition_with_old_expression() {
        let source = r#"
            entity Vault {
                mut balance: Int;
                pub fn withdraw(amount: Int) -> Result<Int, String>
                    requires amount > 0 && amount <= self.balance
                    ensures self.balance == old(self.balance) - amount
                    ensures self.balance >= 0
                    ensures self.balance < old(self.balance)
                {
                    self.balance = self.balance - amount;
                    return Ok(self.balance);
                }
            }
        "#;
        let mut parser = Parser::from_source(source).unwrap();
        let prog = parser.parse_program().unwrap();
        let ordyn_ast::Declaration::Entity(entity) = &prog.declarations[0] else {
            panic!("expected entity");
        };
        let ordyn_ast::EntityMember::Method(method) = &entity.members[1] else {
            panic!("expected method");
        };
        let results = ContractProver::verify_function(method);
        assert_eq!(results.len(), 3);
        for (idx, res) in results.iter().enumerate() {
            assert!(
                matches!(res, VerificationResult::Proven { .. }),
                "Expected ensures clause {} to be statically PROVEN, got {:?}",
                idx,
                res
            );
        }
    }

    #[test]
    fn test_integer_parity_unsat_via_gcd_tightening() {
        // 2 * x == 1 has a rational solution (x = 0.5) over Q,
        // but NO integer solution over Z! Verify GCD tightening catches this:
        // If precondition is (2 * x == 1), then ANY postcondition holds vacuously,
        // OR testing target (2 * x != 1) with empty preconditions is PROVEN!
        let source = r#"
            fn odd_even(x: Int) -> Int
                ensures 2 * x != 1
            {
                return x;
            }
        "#;
        let mut parser = Parser::from_source(source).unwrap();
        let prog = parser.parse_program().unwrap();
        let ordyn_ast::Declaration::Function(func) = &prog.declarations[0] else {
            panic!("expected function");
        };
        let results = ContractProver::verify_function(func);
        assert_eq!(results.len(), 1);
        assert!(
            matches!(results[0], VerificationResult::Proven { .. }),
            "2 * x != 1 over Z must be proven via GCD tightening: {:?}",
            results[0]
        );
    }

    #[test]
    fn test_hoare_prestate_vs_poststate_soundness() {
        // Buggy postcondition: `ensures self.balance >= amount` after withdrawing `amount`.
        // Even though `requires amount <= self.balance` held BEFORE mutation,
        // after `self.balance = self.balance - amount` (e.g. old = 1, amount = 1 -> new = 0 < 1),
        // the postcondition is FALSE and must be FALSIFIED!
        let source = r#"
            entity Vault {
                mut balance: Int;
                pub fn buggy_withdraw(amount: Int) -> Result<Int, String>
                    requires amount > 0 && amount <= self.balance
                    ensures self.balance >= amount
                {
                    self.balance = self.balance - amount;
                    return Ok(self.balance);
                }
            }
        "#;
        let mut parser = Parser::from_source(source).unwrap();
        let prog = parser.parse_program().unwrap();
        let ordyn_ast::Declaration::Entity(entity) = &prog.declarations[0] else {
            panic!("expected entity");
        };
        let ordyn_ast::EntityMember::Method(method) = &entity.members[1] else {
            panic!("expected method");
        };
        let results = ContractProver::verify_function(method);
        assert_eq!(results.len(), 1);
        assert!(
            matches!(results[0], VerificationResult::Falsified { .. }),
            "Buggy post-state contract must be falsified, got {:?}",
            results[0]
        );
    }
}

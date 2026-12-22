//! Z3 subprocess runner, bounded reachability (BMC), and sound k-induction verifier.

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use zork_ir::{ZirMetadata, ZirModule};

use crate::encoder::{
    emit_action_step_query, emit_any_action_transition, emit_initial_constraints, ActionStepCtx,
    EncodeMode, SmtBuilder, SymState,
};
use crate::expr::parse_expr;
use crate::model::ContractModel;
use crate::VerifyOutcome;

pub fn generate_smtlib_with_meta(module: &ZirModule, meta: &ZirMetadata) -> String {
    let model = ContractModel::build(module, meta);
    let (smt, _) = build_k1_query_inner(module, &model);
    smt
}

struct K1QueryMeta {
    checked_count: usize,
    skipped_invs: Vec<String>,
    skipped_ensures: Vec<(String, String)>,
    encodable_invs: Vec<(String, String)>,
}

fn build_k1_query_inner(module: &ZirModule, model: &ContractModel) -> (String, K1QueryMeta) {
    let mut b = SmtBuilder::new();
    b.out
        .push_str(&format!("; Zork SMT-LIB2 verification query for {}\n", module.name));
    b.out.push_str(&format!("(set-logic {})\n", model.logic_name()));

    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);

    b.out.push_str("; === Base Case (init) ===\n");
    let base_saved_scope = b.scope.clone();
    let base_saved_env = b.save_env();
    b.out.push_str("(push 1)\n");
    emit_initial_constraints(&mut b, module, model, &s0, true);
    let init_scope = b.scope.clone();
    b.emit_scope_domain_bounds(model, &s0, &init_scope);
    b.out.push_str("(echo \"INIT_CHECK\")\n");
    b.out.push_str("(check-sat)\n");

    let mut checked_count = 0usize;
    let mut skipped_invs = Vec::new();
    let mut encodable_invs: Vec<(String, String)> = Vec::new();

    for inv in &module.invariants {
        b.out
            .push_str(&format!("; invariant {}: {}\n", inv.name, inv.condition));
        b.out.push_str("(push 1)\n");
        let saved_scope = b.scope.clone();
        if let Some(expr) = b.encode_invariant_skolem(&inv.condition, model, &s0) {
            let cur_scope = b.scope.clone();
            b.emit_scope_domain_bounds(model, &s0, &cur_scope);
            checked_count += 1;
            encodable_invs.push((inv.name.clone(), inv.condition.clone()));
            b.out.push_str(&format!("(echo \"INV:{}\")\n", inv.name));
            b.out.push_str(&format!("(assert (not {expr}))\n"));
            b.out.push_str("(check-sat)\n");
            b.out.push_str("(pop 1)\n");
        } else {
            b.out.push_str("(pop 1)\n");
            skipped_invs.push(format!("{} ({})", inv.name, inv.condition));
            b.out.push_str(&format!(
                "; skipped unsupported invariant expression: {}\n",
                inv.condition
            ));
        }
        b.scope = saved_scope;
    }
    b.out.push_str("(pop 1)\n");
    b.scope = base_saved_scope;
    b.restore_env(base_saved_env);

    let mut skipped_ensures = Vec::new();
    if (!encodable_invs.is_empty() || model.has_any_ensures) && !module.actions.is_empty() {
        b.out.push_str("; === Inductive Steps (k=1) ===\n");
        emit_initial_constraints(&mut b, module, model, &s0, false);
        for (action_idx, action) in module.actions.iter().enumerate() {
            let param_types: std::collections::BTreeMap<&str, &str> = action
                .params
                .iter()
                .map(|p| (p.name.as_str(), p.ty.as_str()))
                .collect();
            let action_mutated = model.collect_action_mutated_symbols(action, module);
            let target_invs: Vec<(String, String)> = encodable_invs
                .iter()
                .filter(|(_, cond)| {
                    model
                        .collect_expr_symbols(cond, &param_types)
                        .is_none_or(|refs| refs.iter().any(|s| action_mutated.contains(s)))
                })
                .cloned()
                .collect();
            let ctx = ActionStepCtx {
                action,
                action_idx,
                model,
                encodable_invs: &encodable_invs,
                target_invs: &target_invs,
                check_ensures: true,
                with_model: false,
                assert_ih: true,
            };
            let (emitted, sk_ens) = emit_action_step_query(&mut b, &ctx, &s0);
            checked_count += emitted;
            skipped_ensures.extend(sk_ens);
        }
    }

    let out = b.out;
    (
        out,
        K1QueryMeta {
            checked_count,
            skipped_invs,
            skipped_ensures,
            encodable_invs,
        },
    )
}

pub fn verify_module_with_meta(module: &ZirModule, meta: &ZirMetadata) -> VerifyOutcome {
    let model = ContractModel::build(module, meta);
    if module.invariants.is_empty() && !model.has_any_ensures {
        return VerifyOutcome::Proved;
    }

    let (smt, k1_meta) = build_k1_query_inner(module, &model);
    if k1_meta.checked_count == 0 {
        let mut msg = Vec::new();
        if !k1_meta.skipped_invs.is_empty() {
            msg.push(format!("skipped: {}", k1_meta.skipped_invs.join(", ")));
        }
        if !k1_meta.skipped_ensures.is_empty() {
            let es: Vec<String> = k1_meta
                .skipped_ensures
                .iter()
                .map(|(a, e)| format!("{a}: {e}"))
                .collect();
            msg.push(format!("skipped ensures: {}", es.join(", ")));
        }
        return VerifyOutcome::Unknown(format!(
            "no invariants/ensures could be encoded for Z3; {}",
            msg.join("; ")
        ));
    }

    let Some(output) = run_z3(&smt) else {
        return VerifyOutcome::SolverUnavailable;
    };

    enum PendingCheck {
        Base(String),
        Step(usize, String),
        Ensure(usize, usize),
    }

    let mut checking_init = false;
    let mut init_sat = false;
    let mut current_check: Option<PendingCheck> = None;
    let mut failed_inv: Option<String> = None;
    let mut failed_ens: Option<(usize, usize)> = None;
    let mut failed_steps: Vec<(usize, String)> = Vec::new();
    let mut unknown_invs: Vec<String> = Vec::new();
    let mut unsat_count = 0usize;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line == "INIT_CHECK" {
            checking_init = true;
            current_check = None;
        } else if checking_init {
            if line == "sat" {
                init_sat = true;
                checking_init = false;
            } else if line == "unsat" {
                return VerifyOutcome::Unknown(
                    "init/default constraints are unsatisfiable (vacuous proof prevented)"
                        .to_string(),
                );
            } else if line == "unknown" || line.starts_with("(error") {
                return VerifyOutcome::Unknown(format!(
                    "init satisfiability check returned '{line}'"
                ));
            }
        } else if let Some(rest) = line.strip_prefix("INV:") {
            current_check = Some(PendingCheck::Base(rest.to_string()));
        } else if let Some(rest) = line.strip_prefix("STEP:") {
            if let Some((idx_s, inv_name)) = rest.split_once(':') {
                if let Ok(idx) = idx_s.parse::<usize>() {
                    current_check = Some(PendingCheck::Step(idx, inv_name.to_string()));
                }
            }
        } else if let Some(rest) = line.strip_prefix("ENS:") {
            if let Some((act_s, ens_s)) = rest.split_once(':') {
                if let (Ok(act_i), Ok(ens_i)) = (act_s.parse::<usize>(), ens_s.parse::<usize>()) {
                    current_check = Some(PendingCheck::Ensure(act_i, ens_i));
                }
            }
        } else if line == "unsat" {
            unsat_count += 1;
            current_check = None;
        } else if line == "sat" {
            match current_check.take() {
                Some(PendingCheck::Base(inv_name)) => {
                    failed_inv = Some(inv_name);
                    break;
                }
                Some(PendingCheck::Ensure(act_idx, ens_idx)) => {
                    failed_ens = Some((act_idx, ens_idx));
                    break;
                }
                Some(PendingCheck::Step(idx, inv_name)) => {
                    failed_steps.push((idx, inv_name));
                }
                None => {
                    return VerifyOutcome::Unknown(format!(
                        "unexpected Z3 'sat' without invariant marker:\n{output}"
                    ));
                }
            }
        } else if line == "unknown" || line.starts_with("(error") {
            let label = match current_check.take() {
                Some(PendingCheck::Base(n)) => n,
                Some(PendingCheck::Step(idx, n)) => {
                    let act = module
                        .actions
                        .get(idx)
                        .map(|a| a.name.as_str())
                        .unwrap_or("?");
                    format!("{act}:{n}")
                }
                Some(PendingCheck::Ensure(idx, ei)) => {
                    let act = module
                        .actions
                        .get(idx)
                        .map(|a| a.name.as_str())
                        .unwrap_or("?");
                    format!("{act}:ensures[{ei}]")
                }
                None => "<unnamed>".to_string(),
            };
            unknown_invs.push(format!("{label}: {line}"));
        }
    }

    if !init_sat {
        return VerifyOutcome::Unknown("missing satisfiable INIT_CHECK result from Z3".to_string());
    }

    if let Some(inv_name) = failed_inv {
        return build_base_counterexample(module, &model, &inv_name);
    }

    if let Some((action_idx, ens_idx)) = failed_ens {
        return build_ensures_counterexample(
            module,
            &model,
            &k1_meta.encodable_invs,
            action_idx,
            ens_idx,
        );
    }

    if !failed_steps.is_empty() {
        let mut bmc_base1_unsat = false;
        for depth in 1..=3 {
            match run_bmc_depth(module, &model, &k1_meta.encodable_invs, depth) {
                BmcResult::Counterexample(ce) => return VerifyOutcome::Counterexample(ce),
                BmcResult::AllUnsat => {
                    if depth == 1 {
                        bmc_base1_unsat = true;
                    }
                }
                BmcResult::Unknown => {
                    if depth == 1 {
                        bmc_base1_unsat = false;
                    }
                }
            }
        }

        match run_k2_induction(module, &model, &k1_meta.encodable_invs, &failed_steps) {
            K2Result::AllUnsat => {
                if bmc_base1_unsat
                    && k1_meta.skipped_invs.is_empty()
                    && k1_meta.skipped_ensures.is_empty()
                    && unknown_invs.is_empty()
                {
                    return VerifyOutcome::Proved;
                }
            }
            K2Result::Counterexample(action_idx, inv_name) => {
                return build_step_counterexample(
                    module,
                    &model,
                    &k1_meta.encodable_invs,
                    action_idx,
                    &inv_name,
                );
            }
            K2Result::Unknown(reason) => {
                unknown_invs.push(reason);
            }
        }
    }

    if !k1_meta.skipped_invs.is_empty()
        || !k1_meta.skipped_ensures.is_empty()
        || !unknown_invs.is_empty()
        || unsat_count != k1_meta.checked_count
    {
        let mut reasons = Vec::new();
        if !k1_meta.skipped_invs.is_empty() {
            reasons.push(format!(
                "skipped unsupported: {}",
                k1_meta.skipped_invs.join(", ")
            ));
        }
        if !k1_meta.skipped_ensures.is_empty() {
            let es: Vec<String> = k1_meta
                .skipped_ensures
                .iter()
                .map(|(a, e)| format!("{a}: {e}"))
                .collect();
            reasons.push(format!("skipped unsupported ensures: {}", es.join(", ")));
        }
        if !unknown_invs.is_empty() {
            reasons.push(format!(
                "solver returned unknown/error: {}",
                unknown_invs.join("; ")
            ));
        }
        if unsat_count != k1_meta.checked_count && unknown_invs.is_empty() && failed_steps.is_empty()
        {
            reasons.push(format!(
                "expected {} unsat results, got {unsat_count}",
                k1_meta.checked_count
            ));
        }
        return VerifyOutcome::Unknown(reasons.join(" | "));
    }

    VerifyOutcome::Proved
}

fn build_base_counterexample(
    module: &ZirModule,
    model: &ContractModel,
    inv_name: &str,
) -> VerifyOutcome {
    let cond = module
        .invariants
        .iter()
        .find(|i| i.name == inv_name)
        .map(|i| i.condition.as_str())
        .unwrap_or("");
    let mut b = SmtBuilder::new();
    b.out.push_str(&format!("(set-logic {})\n", model.logic_name()));
    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);
    emit_initial_constraints(&mut b, module, model, &s0, true);
    if let Some(expr) = b.encode_invariant_skolem(cond, model, &s0) {
        let sc = b.scope.clone();
        b.emit_scope_domain_bounds(model, &s0, &sc);
        b.out
            .push_str(&format!("(assert (not {expr}))\n(check-sat)\n(get-model)\n"));
    }
    let z3_out = run_z3(&b.out).unwrap_or_default();
    VerifyOutcome::Counterexample(format!("invariant '{inv_name}' ({cond}) violated:\n{z3_out}"))
}

fn build_step_counterexample(
    module: &ZirModule,
    model: &ContractModel,
    encodable_invs: &[(String, String)],
    action_idx: usize,
    inv_name: &str,
) -> VerifyOutcome {
    let action = &module.actions[action_idx];
    let cond = module
        .invariants
        .iter()
        .find(|i| i.name == inv_name)
        .map(|i| i.condition.as_str())
        .unwrap_or("");
    let target_invs = vec![(inv_name.to_string(), cond.to_string())];
    let mut b = SmtBuilder::new();
    b.out.push_str(&format!("(set-logic {})\n", model.logic_name()));
    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);
    emit_initial_constraints(&mut b, module, model, &s0, false);
    let ctx = ActionStepCtx {
        action,
        action_idx,
        model,
        encodable_invs,
        target_invs: &target_invs,
        check_ensures: false,
        with_model: true,
        assert_ih: true,
    };
    emit_action_step_query(&mut b, &ctx, &s0);
    let z3_out = run_z3(&b.out).unwrap_or_default();
    VerifyOutcome::Counterexample(format!(
        "invariant '{inv_name}' ({cond}) violated by action '{}':\n{z3_out}",
        action.name
    ))
}

fn build_ensures_counterexample(
    module: &ZirModule,
    model: &ContractModel,
    encodable_invs: &[(String, String)],
    action_idx: usize,
    ens_idx: usize,
) -> VerifyOutcome {
    let action = &module.actions[action_idx];
    let ens_expr = model
        .action_ensures
        .get(&action.name)
        .and_then(|v| v.get(ens_idx))
        .cloned()
        .unwrap_or_default();

    let mut b = SmtBuilder::new();
    b.out.push_str(&format!("(set-logic {})\n", model.logic_name()));
    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);
    emit_initial_constraints(&mut b, module, model, &s0, false);

    if let Some((entry_state, post_state, conds)) =
        crate::encoder::execute_action_transition(&mut b, action, action_idx, model, &s0)
    {
        let mut sc = b.scope.clone();
        sc.add_from_state(&entry_state);
        b.emit_scope_domain_bounds(model, &s0, &sc);
        for (inv_name, inv_cond) in encodable_invs {
            for ih_smt in b.encode_invariant_ih(inv_cond, model, &s0, &sc) {
                b.out.push_str(&format!("; IH {inv_name}\n(assert {ih_smt})\n"));
            }
        }
        for c in conds {
            b.out.push_str(&format!("(assert {c})\n"));
        }
        if let Some(ast) = parse_expr(&ens_expr) {
            let mut g = Vec::new();
            if let Some((ens_smt, _)) = b.encode_expr(
                &ast,
                model,
                &post_state,
                Some(&entry_state),
                EncodeMode::Invariant,
                &mut g,
                None,
            ) {
                b.out
                    .push_str(&format!("(assert (not {ens_smt}))\n(check-sat)\n(get-model)\n"));
            }
        }
    }
    let z3_out = run_z3(&b.out).unwrap_or_default();
    VerifyOutcome::Counterexample(format!(
        "postcondition '{ens_expr}' violated by action '{}':\n{z3_out}",
        action.name
    ))
}

enum BmcResult {
    AllUnsat,
    Counterexample(String),
    Unknown,
}

fn run_bmc_depth(
    module: &ZirModule,
    model: &ContractModel,
    encodable_invs: &[(String, String)],
    depth: usize,
) -> BmcResult {
    if module.actions.is_empty() || encodable_invs.is_empty() {
        return BmcResult::AllUnsat;
    }

    let mut b = SmtBuilder::new();
    b.out.push_str(&format!(
        "; BMC depth {depth} for {}\n(set-logic {})\n",
        module.name,
        model.logic_name()
    ));

    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);
    emit_initial_constraints(&mut b, module, model, &s0, true);

    let mut states = vec![s0];
    let mut step_choices: Vec<(String, Vec<(usize, String)>)> = Vec::new();
    for t in 0..depth {
        let next_s = SymState::from_model_vars(model, Some(&format!("__bmc{}", t + 1)));
        b.emit_state_decls(model, &next_s);
        let choice_sym = format!("__bmc_choice_{t}");
        let active =
            emit_any_action_transition(&mut b, module, model, &states[t], &next_s, &choice_sym);
        if active.is_empty() {
            return BmcResult::AllUnsat;
        }
        step_choices.push((choice_sym, active));
        states.push(next_s);
    }

    let bmc_scope = b.scope.clone();
    b.emit_scope_domain_bounds(model, &states[0], &bmc_scope);

    let last = states.last().expect("non-empty");
    for (inv_name, inv_cond) in encodable_invs {
        b.out.push_str("(push 1)\n");
        let saved = b.scope.clone();
        if let Some(expr) = b.encode_invariant_skolem(inv_cond, model, last) {
            let cur = b.scope.clone();
            b.emit_scope_domain_bounds(model, &states[0], &cur);
            b.out.push_str(&format!("(echo \"BMC:{inv_name}\")\n"));
            b.out.push_str(&format!("(assert (not {expr}))\n(check-sat)\n"));
        }
        b.scope = saved;
        b.out.push_str("(pop 1)\n");
    }

    let Some(output) = run_z3(&b.out) else {
        return BmcResult::Unknown;
    };

    let mut cur_inv: Option<String> = None;
    let mut any_unknown = false;
    let mut hit_inv: Option<String> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(name) = line.strip_prefix("BMC:") {
            cur_inv = Some(name.to_string());
        } else if line == "sat" {
            if let Some(name) = cur_inv.take() {
                hit_inv = Some(name);
                break;
            }
        } else if line == "unsat" {
            cur_inv = None;
        } else if line == "unknown" || line.starts_with("(error") {
            any_unknown = true;
            cur_inv = None;
        }
    }

    if let Some(inv_name) = hit_inv {
        let cond = encodable_invs
            .iter()
            .find(|(n, _)| n == &inv_name)
            .map(|(_, c)| c.as_str())
            .unwrap_or("");
        let mut mb = SmtBuilder::new();
        mb.out.push_str(&format!("(set-logic {})\n", model.logic_name()));
        let s0 = SymState::from_model_vars(model, None);
        mb.emit_state_decls(model, &s0);
        emit_initial_constraints(&mut mb, module, model, &s0, true);
        let mut m_states = vec![s0];
        let mut m_choices = Vec::new();
        for t in 0..depth {
            let next_s = SymState::from_model_vars(model, Some(&format!("__bmc{}", t + 1)));
            mb.emit_state_decls(model, &next_s);
            let choice_sym = format!("__bmc_choice_{t}");
            let active = emit_any_action_transition(
                &mut mb,
                module,
                model,
                &m_states[t],
                &next_s,
                &choice_sym,
            );
            m_choices.push((choice_sym, active));
            m_states.push(next_s);
        }
        let m_last = m_states.last().expect("non-empty");
        if let Some(expr) = mb.encode_invariant_skolem(cond, model, m_last) {
            let cur = mb.scope.clone();
            mb.emit_scope_domain_bounds(model, &m_states[0], &cur);
            mb.out
                .push_str(&format!("(assert (not {expr}))\n(check-sat)\n(get-model)\n"));
        }
        let z3_model = run_z3(&mb.out).unwrap_or_default();
        let trace = extract_bmc_trace(&z3_model, &m_choices);
        let trace_str = if trace.is_empty() {
            format!("{depth}-step trace")
        } else {
            trace.join(" -> ")
        };
        return BmcResult::Counterexample(format!(
            "invariant '{inv_name}' ({cond}) violated after {depth} step(s) [{trace_str}]:\n{z3_model}"
        ));
    }

    if any_unknown {
        BmcResult::Unknown
    } else {
        BmcResult::AllUnsat
    }
}

fn extract_bmc_trace(model_out: &str, choices: &[(String, Vec<(usize, String)>)]) -> Vec<String> {
    let mut trace = Vec::new();
    for (sym, active) in choices {
        let needle = format!("(define-fun {sym} () Int");
        if let Some(pos) = model_out.find(&needle) {
            let after = &model_out[pos + needle.len()..];
            let num_str: String = after
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(sel) = num_str.parse::<usize>() {
                if let Some((_, name)) = active.get(sel) {
                    trace.push(name.clone());
                }
            }
        }
    }
    trace
}

enum K2Result {
    AllUnsat,
    Counterexample(usize, String),
    Unknown(String),
}

fn run_k2_induction(
    module: &ZirModule,
    model: &ContractModel,
    encodable_invs: &[(String, String)],
    failed_steps: &[(usize, String)],
) -> K2Result {
    let mut b = SmtBuilder::new();
    b.out.push_str(&format!(
        "; k=2 inductive step for {}\n(set-logic {})\n",
        module.name,
        model.logic_name()
    ));

    let s0 = SymState::from_model_vars(model, None);
    b.emit_state_decls(model, &s0);
    emit_initial_constraints(&mut b, module, model, &s0, false);

    // T(S_0, S_1)
    let s1 = SymState::from_model_vars(model, Some("__k2_s1"));
    b.emit_state_decls(model, &s1);
    let active = emit_any_action_transition(&mut b, module, model, &s0, &s1, "__k2_choice0");
    if active.is_empty() {
        return K2Result::AllUnsat;
    }

    // Assert IH(S_0) and domain bounds on S_0 over all IDs/keys from T(S0->S1) BEFORE (check-sat) queries
    let s0_scope = b.scope.clone();
    b.emit_scope_domain_bounds(model, &s0, &s0_scope);
    for (inv_name, inv_cond) in encodable_invs {
        for ih0 in b.encode_invariant_ih(inv_cond, model, &s0, &s0_scope) {
            b.out.push_str(&format!("; IH0 {inv_name}\n(assert {ih0})\n"));
        }
    }

    let mut unique_actions = BTreeSet::new();
    for (aidx, _) in failed_steps {
        unique_actions.insert(*aidx);
    }

    for action_idx in unique_actions {
        let action = &module.actions[action_idx];
        let targets: Vec<(String, String)> = failed_steps
            .iter()
            .filter(|(i, _)| *i == action_idx)
            .filter_map(|(_, inv_name)| {
                encodable_invs
                    .iter()
                    .find(|(n, _)| n == inv_name)
                    .cloned()
            })
            .collect();
        let ctx = ActionStepCtx {
            action,
            action_idx,
            model,
            encodable_invs,
            target_invs: &targets,
            check_ensures: false,
            with_model: false,
            assert_ih: true,
        };
        emit_action_step_query(&mut b, &ctx, &s1);
    }

    let Some(output) = run_z3(&b.out) else {
        return K2Result::Unknown("z3 unavailable during k=2 check".to_string());
    };

    let mut cur: Option<(usize, String)> = None;
    for raw in output.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("STEP:") {
            if let Some((idx_s, inv_name)) = rest.split_once(':') {
                if let Ok(idx) = idx_s.parse::<usize>() {
                    cur = Some((idx, inv_name.to_string()));
                }
            }
        } else if line == "unsat" {
            cur = None;
        } else if line == "sat" {
            if let Some((idx, inv_name)) = cur.take() {
                return K2Result::Counterexample(idx, inv_name);
            }
        } else if line == "unknown" || line.starts_with("(error") {
            let label = cur
                .take()
                .map(|(i, n)| format!("{}:{n}", module.actions[i].name))
                .unwrap_or_else(|| "k2".to_string());
            return K2Result::Unknown(format!("k=2 {label}: {line}"));
        }
    }

    K2Result::AllUnsat
}

pub fn run_z3(smt: &str) -> Option<String> {
    let child = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = child.ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(smt.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

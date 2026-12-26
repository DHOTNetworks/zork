//! Static safety checker:
//! 1. Mandatory `by` auth declaration on every action
//! 2. Compile-time Checks-Effects-Interactions (CEI) / reentrancy analysis
//! 3. Linear Move-style resource safety (no implicit double-consume / drop)
//! 4. Domain unit consistency (`Amount<T, decimals: N>`)
//! 5. Lowering verified AST -> `ZirModule` + `ZirMetadata`

use std::collections::{HashMap, HashSet};

pub mod lower_mir;
pub mod security;

use zork_diagnostics::{Diagnostic, Severity};
use zork_ir::*;
use zork_syntax::ast::*;

pub fn check_program(program: &Program) -> Result<Vec<ZirModule>, Vec<Diagnostic>> {
    check_program_with_meta(program).map(|pairs| pairs.into_iter().map(|(m, _)| m).collect())
}

pub fn check_program_with_meta(
    program: &Program,
) -> Result<Vec<(ZirModule, ZirMetadata)>, Vec<Diagnostic>> {
    let mut modules = Vec::new();
    let mut diags = Vec::new();
    for contract in &program.contracts {
        match check_contract_inner(contract, Some(&program.interfaces)) {
            Ok(pair) => modules.push(pair),
            Err(mut errs) => diags.append(&mut errs),
        }
    }
    if diags.is_empty() {
        Ok(modules)
    } else {
        Err(diags)
    }
}

/// Runs the opt-in `E0210` zero-amount transfer lint (`--warn-zero-transfer`).
/// Returns `Severity::Warning` diagnostics; never fails compilation on its own.
pub fn check_zero_transfer_warnings(program: &Program) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for contract in &program.contracts {
        security::check_contract_zero_transfer_warnings(contract, &mut diags);
    }
    diags
}

pub fn check_contract(contract: &Contract) -> Result<ZirModule, Vec<Diagnostic>> {
    check_contract_with_meta(contract).map(|(m, _)| m)
}

pub fn check_contract_with_meta(
    contract: &Contract,
) -> Result<(ZirModule, ZirMetadata), Vec<Diagnostic>> {
    check_contract_inner(contract, None)
}

fn check_contract_inner(
    contract: &Contract,
    interfaces: Option<&[InterfaceDecl]>,
) -> Result<(ZirModule, ZirMetadata), Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut entities = Vec::new();
    let mut resources = Vec::new();
    let mut resource_names = HashSet::new();
    let mut entity_names = HashSet::new();
    let mut singleton_entity_names = HashSet::new();
    let mut events = Vec::new();
    let mut event_param_counts: HashMap<String, usize> = HashMap::new();
    let mut invariants = Vec::new();
    let mut init_decl_zir: Option<ZirInit> = None;
    let mut actions = Vec::new();

    // Scoped metadata tables (never collide across different records)
    let mut scoped_decimals: HashMap<(String, String), u8> = HashMap::new();
    let mut record_field_types: HashMap<(String, String), TypeExpr> = HashMap::new();
    let mut dict_types: HashMap<String, (TypeExpr, TypeExpr)> = HashMap::new();
    let mut dict_fields: HashMap<(String, String), (TypeExpr, TypeExpr)> = HashMap::new();
    let mut resource_balance_decimals: HashMap<String, u8> = HashMap::new();

    let mut const_types: HashMap<String, TypeExpr> = HashMap::new();
    let mut const_int_values: HashMap<String, u64> = HashMap::new();
    let mut enum_names: HashSet<String> = HashSet::new();
    let mut helper_ret_types: HashMap<String, TypeExpr> = HashMap::new();

    // Validate typed integer literal bounds across the contract (E0221)
    check_contract_int_literal_ranges(contract, &mut diags);

    // Duplicate declaration checks per namespace
    let mut seen_types: HashSet<String> = HashSet::new();
    let mut seen_consts: HashSet<String> = HashSet::new();
    let mut seen_roles: HashSet<String> = HashSet::new();
    let mut seen_events: HashSet<String> = HashSet::new();
    let mut seen_errors: HashSet<String> = HashSet::new();
    let mut seen_callables: HashSet<String> = HashSet::new();
    let mut seen_helpers: HashSet<String> = HashSet::new();

    let mut meta = ZirMetadata {
        upgradeable: contract.upgradeable.as_ref().map(fmt_expr),
        implements: contract.implements.clone(),
        ..Default::default()
    };

    // First pass: collect declarations, duplicates, fields, consts, roles, enums, events, helpers
    for item in &contract.items {
        match item {
            ContractItem::Const(c) => {
                if !seen_consts.insert(c.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate const declaration '{}' in contract '{}'",
                            c.name, contract.name
                        ),
                        span: c.span,
                    });
                }
                security::check_expr_security(&c.value, &c.name, &mut diags);
                const_types.insert(c.name.clone(), c.ty.clone());
                if let Expr::Int(v, _) = &c.value {
                    let (digits, _) = zork_ir::mir::split_int_suffix(v);
                    if let Ok(n) = digits.parse::<u64>() {
                        const_int_values.insert(c.name.clone(), n);
                    }
                }
                meta.consts.push(ZirConst {
                    name: c.name.clone(),
                    ty: fmt_type_expr(&c.ty),
                    value: fmt_expr(&c.value),
                });
            }
            ContractItem::Role(r) => {
                if !seen_roles.insert(r.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate role declaration '{}' in contract '{}'",
                            r.name, contract.name
                        ),
                        span: r.span,
                    });
                }
                meta.roles.push(ZirRole {
                    name: r.name.clone(),
                    target: fmt_expr(&r.target),
                });
            }
            ContractItem::Enum(e) => {
                if !seen_types.insert(e.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate type declaration '{}' in contract '{}'",
                            e.name, contract.name
                        ),
                        span: e.span,
                    });
                }
                enum_names.insert(e.name.clone());
                meta.enums.push(ZirEnum {
                    name: e.name.clone(),
                    variants: e.variants.clone(),
                });
            }
            ContractItem::Entity(e) => {
                if !seen_types.insert(e.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate entity/type declaration '{}' in contract '{}'",
                            e.name, contract.name
                        ),
                        span: e.span,
                    });
                }
                entity_names.insert(e.name.clone());
                if e.is_singleton {
                    singleton_entity_names.insert(e.name.clone());
                }
                let mut fields = Vec::new();
                for f in &e.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    record_field_types.insert((e.name.clone(), f.name.clone()), f.ty.clone());
                    if let Some(def) = &f.default {
                        security::check_expr_security(def, &e.name, &mut diags);
                    }
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((e.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                    if let Some(d) = f.ty.decimals {
                        scoped_decimals.insert((e.name.clone(), f.name.clone()), d);
                    }
                    meta.field_meta.push(build_field_meta(&e.name, f, &enum_names));
                    fields.push(ZirField {
                        name: f.name.clone(),
                        ty: f.ty.name.clone(),
                        decimals: f.ty.decimals,
                        default: f.default.as_ref().map(fmt_expr),
                    });
                }
                entities.push(ZirRecord { name: e.name.clone(), is_resource: false, fields });
            }
            ContractItem::Resource(r) => {
                if !seen_types.insert(r.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate resource/type declaration '{}' in contract '{}'",
                            r.name, contract.name
                        ),
                        span: r.span,
                    });
                }
                resource_names.insert(r.name.clone());
                let mut fields = Vec::new();
                let mut res_amt_dec = None;
                for f in &r.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    record_field_types.insert((r.name.clone(), f.name.clone()), f.ty.clone());
                    if let Some(def) = &f.default {
                        security::check_expr_security(def, &r.name, &mut diags);
                    }
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((r.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                    if let Some(d) = f.ty.decimals {
                        scoped_decimals.insert((r.name.clone(), f.name.clone()), d);
                        if f.ty.name == "Amount" && (f.name == "amount" || f.name == "balance" || res_amt_dec.is_none()) {
                            res_amt_dec = Some(d);
                        }
                    }
                    meta.field_meta.push(build_field_meta(&r.name, f, &enum_names));
                    fields.push(ZirField {
                        name: f.name.clone(),
                        ty: f.ty.name.clone(),
                        decimals: f.ty.decimals,
                        default: f.default.as_ref().map(fmt_expr),
                    });
                }
                if let Some(d) = res_amt_dec {
                    resource_balance_decimals.insert(r.name.clone(), d);
                }
                resources.push(ZirRecord { name: r.name.clone(), is_resource: true, fields });
            }
            ContractItem::Struct(s) => {
                if !seen_types.insert(s.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate struct/type declaration '{}' in contract '{}'",
                            s.name, contract.name
                        ),
                        span: s.span,
                    });
                }
                for f in &s.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    record_field_types.insert((s.name.clone(), f.name.clone()), f.ty.clone());
                    if let Some(def) = &f.default {
                        security::check_expr_security(def, &s.name, &mut diags);
                    }
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((s.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                    if let Some(d) = f.ty.decimals {
                        scoped_decimals.insert((s.name.clone(), f.name.clone()), d);
                    }
                    meta.field_meta.push(build_field_meta(&s.name, f, &enum_names));
                }
            }
            ContractItem::Event(ev) => {
                if !seen_events.insert(ev.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate event declaration '{}' in contract '{}'",
                            ev.name, contract.name
                        ),
                        span: ev.span,
                    });
                }
                let indexed_count = ev.indexed.iter().filter(|&&b| b).count();
                if indexed_count > 3 {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0309",
                        message: format!(
                            "event '{}' has {indexed_count} indexed parameters; at most 3 are allowed",
                            ev.name
                        ),
                        span: ev.span,
                    });
                }
                event_param_counts.insert(ev.name.clone(), ev.params.len());
                events.push(ZirEvent {
                    name: ev.name.clone(),
                    fields: ev
                        .params
                        .iter()
                        .map(|p| ZirField {
                            name: p.name.clone(),
                            ty: p.ty.name.clone(),
                            decimals: p.ty.decimals,
                            default: None,
                        })
                        .collect(),
                });
            }
            ContractItem::Error(err) => {
                if !seen_errors.insert(err.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate error declaration '{}' in contract '{}'",
                            err.name, contract.name
                        ),
                        span: err.span,
                    });
                }
            }
            ContractItem::Helper(h) => {
                if !seen_helpers.insert(h.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate helper declaration '{}' in contract '{}'",
                            h.name, contract.name
                        ),
                        span: h.span,
                    });
                }
                if let Some(rt) = &h.ret_ty {
                    helper_ret_types.insert(h.name.clone(), rt.clone());
                }
            }
            ContractItem::Action(a) => {
                if !seen_callables.insert(a.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate action/view declaration '{}' in contract '{}'",
                            a.name, contract.name
                        ),
                        span: a.span,
                    });
                }
            }
            ContractItem::View(v) => {
                if !seen_callables.insert(v.name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0217",
                        message: format!(
                            "duplicate action/view declaration '{}' in contract '{}'",
                            v.name, contract.name
                        ),
                        span: v.span,
                    });
                }
            }
            ContractItem::Invariant(inv) => {
                security::check_expr_security(&inv.condition, &inv.name, &mut diags);
                invariants.push(ZirInvariant {
                    name: inv.name.clone(),
                    condition: fmt_expr(&inv.condition),
                });
            }
            ContractItem::Init(_) => {}
        }
    }

    // Validate `implements` against Program.interfaces when available
    if let Some(ifaces) = interfaces {
        validate_implements(contract, ifaces, &mut diags);
    }

    // Check invariants for decimal mismatches
    let mut base_env = CheckEnv {
        fields: &dict_fields,
        fallback_fields: &dict_types,
        scoped_decimals: &scoped_decimals,
        record_field_types: &record_field_types,
        resource_balance_decimals: &resource_balance_decimals,
        const_types: &const_types,
        const_int_values: &const_int_values,
        enum_names: &enum_names,
        helper_ret_types: &helper_ret_types,
        locals: HashMap::new(),
        record_vars: HashMap::new(),
        scalar_locals: HashMap::new(),
        local_type_exprs: HashMap::new(),
        var_decimals: HashMap::new(),
        mut_locals: HashSet::new(),
    };
    for name in entity_names.iter().chain(resource_names.iter()) {
        base_env.record_vars.insert(name.clone(), name.clone());
        base_env.local_type_exprs.insert(
            name.clone(),
            TypeExpr {
                name: name.clone(),
                args: vec![],
                decimals: None,
                span: contract.span,
            },
        );
    }
    for item in &contract.items {
        if let ContractItem::Invariant(inv) = item {
            check_expr_decimals(&inv.condition, &base_env, &inv.name, &mut diags);
        }
    }

    // Second pass: check helpers, init, actions, views recursively
    for item in &contract.items {
        match item {
            ContractItem::Helper(helper) => {
                security::check_helper_security(helper, &mut diags);
                let mut helper_env = base_env.clone();
                let mut mut_params = HashSet::new();
                let mut immut_params = HashSet::new();
                let mut zir_params = Vec::new();
                for p in &helper.params {
                    bind_param_env(
                        p,
                        &resource_names,
                        &mut helper_env,
                        &mut mut_params,
                        &mut immut_params,
                        &mut zir_params,
                        &mut diags,
                    );
                }
                let mut saw_interaction = false;
                let mut destroyed = HashSet::new();
                check_stmts_recursive(
                    &helper.body,
                    &helper.name,
                    StmtMode::Helper,
                    &mut helper_env,
                    &mut_params,
                    &immut_params,
                    &mut saw_interaction,
                    &mut destroyed,
                    &mut diags,
                );
                meta.helpers.push(ZirHelper {
                    name: helper.name.clone(),
                    params: zir_params,
                    ret_ty: helper.ret_ty.as_ref().map(fmt_type_expr),
                    effects: lower_stmts_to_zir(&helper.body),
                });
            }
            ContractItem::Init(init_decl) => {
                security::check_init_security(init_decl, &mut diags);
                check_duplicate_singleton_params(
                    "init",
                    &init_decl.params,
                    &singleton_entity_names,
                    &mut diags,
                );
                let mut init_env = base_env.clone();
                let mut mut_params = HashSet::new();
                let mut immut_params = HashSet::new();
                let mut init_params = Vec::new();
                for p in &init_decl.params {
                    bind_param_env(
                        p,
                        &resource_names,
                        &mut init_env,
                        &mut mut_params,
                        &mut immut_params,
                        &mut init_params,
                        &mut diags,
                    );
                }
                for req in &init_decl.requires {
                    check_expr_dict_indexes(&req.condition, &init_env, &mut diags);
                    check_expr_decimals(&req.condition, &init_env, "init", &mut diags);
                }
                let mut saw_interaction = false;
                let mut destroyed = HashSet::new();
                check_stmts_recursive(
                    &init_decl.body,
                    "init",
                    StmtMode::Init,
                    &mut init_env,
                    &mut_params,
                    &immut_params,
                    &mut saw_interaction,
                    &mut destroyed,
                    &mut diags,
                );
                init_decl_zir = Some(ZirInit {
                    params: init_params,
                    requires: init_decl.requires.iter().map(|r| fmt_expr(&r.condition)).collect(),
                    effects: lower_stmts_to_zir(&init_decl.body),
                });
            }
            ContractItem::Action(action) => {
                security::check_action_security(action, &mut diags);
                check_duplicate_singleton_params(
                    &action.name,
                    &action.params,
                    &singleton_entity_names,
                    &mut diags,
                );
                // Rule 1: Mandatory `by` authorization clause
                let auth = match &action.by {
                    Some(AuthClause::Caller) => "caller".to_string(),
                    Some(AuthClause::Anyone) => "anyone".to_string(),
                    Some(AuthClause::Owner) => "owner".to_string(),
                    Some(AuthClause::Expr(e)) => fmt_expr(e),
                    None => {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0201",
                            message: format!(
                                "action '{}' must declare an explicit `by` clause (e.g., `by caller`, `by anyone`, `by vault.owner`)",
                                action.name
                            ),
                            span: action.span,
                        });
                        "missing".to_string()
                    }
                };

                let mut act_env = base_env.clone();
                let mut mut_params = HashSet::new();
                let mut immut_params = HashSet::new();
                let mut zir_params = Vec::new();
                for p in &action.params {
                    bind_param_env(
                        p,
                        &resource_names,
                        &mut act_env,
                        &mut mut_params,
                        &mut immut_params,
                        &mut zir_params,
                        &mut diags,
                    );
                }

                for req in &action.requires {
                    check_expr_dict_indexes(&req.condition, &act_env, &mut diags);
                    check_expr_decimals(&req.condition, &act_env, &action.name, &mut diags);
                }
                if let Some(auto) = &action.automated {
                    check_expr_dict_indexes(&auto.interval, &act_env, &mut diags);
                    check_expr_decimals(&auto.interval, &act_env, &action.name, &mut diags);
                    if let Some(cond) = &auto.condition {
                        check_expr_dict_indexes(cond, &act_env, &mut diags);
                        check_expr_decimals(cond, &act_env, &action.name, &mut diags);
                    }
                }

                let mut saw_interaction = false;
                let mut destroyed = HashSet::new();
                check_stmts_recursive(
                    &action.body,
                    &action.name,
                    StmtMode::Action,
                    &mut act_env,
                    &mut_params,
                    &immut_params,
                    &mut saw_interaction,
                    &mut destroyed,
                    &mut diags,
                );

                for ens in &action.ensures {
                    check_expr_dict_indexes(ens, &act_env, &mut diags);
                    check_expr_decimals(ens, &act_env, &action.name, &mut diags);
                }
                for em in &action.emits {
                    match event_param_counts.get(&em.event_name) {
                        Some(&expected_arity) => {
                            if em.args.len() != expected_arity {
                                diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "E0218",
                                    message: format!(
                                        "event '{}' in action '{}' expects {} argument(s), found {}",
                                        em.event_name,
                                        action.name,
                                        expected_arity,
                                        em.args.len()
                                    ),
                                    span: em.span,
                                });
                            }
                        }
                        None => {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E0218",
                                message: format!(
                                    "action '{}' emits undeclared event '{}'",
                                    action.name, em.event_name
                                ),
                                span: em.span,
                            });
                        }
                    }
                    for arg in &em.args {
                        check_expr_dict_indexes(arg, &act_env, &mut diags);
                        check_expr_decimals(arg, &act_env, &action.name, &mut diags);
                    }
                }

                let mut effects = lower_stmts_to_zir(&action.body);
                for ens in &action.ensures {
                    effects.push(ZirInstr::Ensure { expr: fmt_expr(ens) });
                }

                meta.action_meta.push(ZirActionMeta {
                    name: action.name.clone(),
                    ret_ty: action.ret_ty.as_ref().map(fmt_type_expr),
                    automated: action.automated.as_ref().map(|a| ZirAutomation {
                        interval: fmt_expr(&a.interval),
                        condition: a.condition.as_ref().map(fmt_expr),
                    }),
                    ensures: action.ensures.iter().map(fmt_expr).collect(),
                });

                actions.push(ZirAction {
                    name: action.name.clone(),
                    auth,
                    params: zir_params,
                    requires: action.requires.iter().map(|r| fmt_expr(&r.condition)).collect(),
                    effects,
                    emits: action.emits.iter().map(|e| e.event_name.clone()).collect(),
                });
            }
            ContractItem::View(view) => {
                security::check_view_security(view, &mut diags);
                check_duplicate_singleton_params(
                    &view.name,
                    &view.params,
                    &singleton_entity_names,
                    &mut diags,
                );
                let mut view_env = base_env.clone();
                let mut mut_params = HashSet::new();
                let mut immut_params = HashSet::new();
                let mut unused_params = Vec::new();
                for p in &view.params {
                    bind_param_env(
                        p,
                        &resource_names,
                        &mut view_env,
                        &mut mut_params,
                        &mut immut_params,
                        &mut unused_params,
                        &mut diags,
                    );
                }
                let mut saw_interaction = false;
                let mut destroyed = HashSet::new();
                check_stmts_recursive(
                    &view.body,
                    &view.name,
                    StmtMode::View,
                    &mut view_env,
                    &mut_params,
                    &immut_params,
                    &mut saw_interaction,
                    &mut destroyed,
                    &mut diags,
                );
            }
            _ => {}
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok((
        ZirModule {
            name: contract.name.clone(),
            version: contract.version.unwrap_or(1),
            entities,
            resources,
            events,
            invariants,
            init: init_decl_zir,
            actions,
        },
        meta,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StmtMode {
    Action,
    Init,
    Helper,
    View,
}

#[derive(Clone)]
struct CheckEnv<'a> {
    fields: &'a HashMap<(String, String), (TypeExpr, TypeExpr)>,
    fallback_fields: &'a HashMap<String, (TypeExpr, TypeExpr)>,
    scoped_decimals: &'a HashMap<(String, String), u8>,
    record_field_types: &'a HashMap<(String, String), TypeExpr>,
    resource_balance_decimals: &'a HashMap<String, u8>,
    const_types: &'a HashMap<String, TypeExpr>,
    const_int_values: &'a HashMap<String, u64>,
    enum_names: &'a HashSet<String>,
    helper_ret_types: &'a HashMap<String, TypeExpr>,
    locals: HashMap<String, (TypeExpr, TypeExpr)>,
    record_vars: HashMap<String, String>,
    scalar_locals: HashMap<String, String>,
    local_type_exprs: HashMap<String, TypeExpr>,
    var_decimals: HashMap<String, u8>,
    mut_locals: HashSet<String>,
}

fn check_duplicate_singleton_params(
    fn_name: &str,
    params: &[Param],
    singleton_entities: &HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut seen: HashMap<String, String> = HashMap::new();
    for p in params {
        if singleton_entities.contains(&p.ty.name) {
            if let Some(prev) = seen.insert(p.ty.name.clone(), p.name.clone()) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0220",
                    message: format!(
                        "function '{}' cannot take multiple parameters ('{}' and '{}') of singleton entity '{}'",
                        fn_name, prev, p.name, p.ty.name
                    ),
                    span: p.span,
                });
            }
        }
    }
}

fn bind_param_env(
    p: &Param,
    resource_names: &HashSet<String>,
    env: &mut CheckEnv<'_>,
    mut_params: &mut HashSet<String>,
    immut_params: &mut HashSet<String>,
    zir_params: &mut Vec<ZirParam>,
    diags: &mut Vec<Diagnostic>,
) {
    validate_dict_type(&p.ty, diags);
    env.local_type_exprs.insert(p.name.clone(), p.ty.clone());
    if is_dict_type(&p.ty) && p.ty.args.len() == 2 {
        env.locals.insert(p.name.clone(), (p.ty.args[0].clone(), p.ty.args[1].clone()));
    } else {
        env.record_vars.insert(p.name.clone(), p.ty.name.clone());
        env.scalar_locals.insert(p.name.clone(), p.ty.name.clone());
    }
    if p.is_mut {
        mut_params.insert(p.name.clone());
    } else {
        immut_params.insert(p.name.clone());
    }
    if let Some(d) = p.ty.decimals {
        env.var_decimals.insert(p.name.clone(), d);
    }
    zir_params.push(ZirParam {
        name: p.name.clone(),
        ty: p.ty.name.clone(),
        is_mut: p.is_mut,
        is_resource: resource_names.contains(&p.ty.name),
    });
}

#[allow(clippy::too_many_arguments)]
fn check_stmts_recursive(
    stmts: &[Stmt],
    fn_name: &str,
    mode: StmtMode,
    env: &mut CheckEnv<'_>,
    mut_params: &HashSet<String>,
    immut_params: &HashSet<String>,
    saw_interaction: &mut bool,
    destroyed: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, is_mut, value, .. } => {
                check_dict_expr(value, None, diags);
                check_expr_dict_indexes(value, env, diags);
                check_expr_decimals(value, env, fn_name, diags);
                if *is_mut {
                    env.mut_locals.insert(name.clone());
                }
                if let Some(ty_expr) = infer_dict_type_expr(value, env) {
                    if is_dict_type(&ty_expr) && ty_expr.args.len() == 2 {
                        env.locals.insert(name.clone(), (ty_expr.args[0].clone(), ty_expr.args[1].clone()));
                        env.local_type_exprs.insert(name.clone(), ty_expr);
                    }
                } else if let Some(te) = infer_full_type_expr(value, env) {
                    if let Some(d) = te.decimals {
                        env.var_decimals.insert(name.clone(), d);
                    }
                    env.record_vars.insert(name.clone(), te.name.clone());
                    env.scalar_locals.insert(name.clone(), te.name.clone());
                    env.local_type_exprs.insert(name.clone(), te);
                } else if let Some(st) = infer_expr_type_env(value, env) {
                    env.scalar_locals.insert(name.clone(), st.clone());
                    env.local_type_exprs.insert(
                        name.clone(),
                        TypeExpr {
                            name: st,
                            args: vec![],
                            decimals: expr_decimals(value, env),
                            span: value.span(),
                        },
                    );
                }
                if let Some(d) = expr_decimals(value, env) {
                    env.var_decimals.insert(name.clone(), d);
                }
            }
            Stmt::Assign { target, value, span } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                if let Some(bname) = root_ident(target) {
                    let is_indexed_or_field = matches!(target, Expr::FieldAccess { .. } | Expr::Index { .. });
                    if (is_indexed_or_field || !env.mut_locals.contains(bname))
                        && immut_params.contains(bname)
                        && !mut_params.contains(bname)
                    {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0205",
                            message: format!(
                                "cannot mutate parameter '{}' in {} '{}' without `mut`",
                                bname,
                                match mode {
                                    StmtMode::Init => "init",
                                    StmtMode::Helper => "helper",
                                    _ => "action",
                                },
                                fn_name
                            ),
                            span: *span,
                        });
                    }
                }
                check_expr_dict_indexes(target, env, diags);
                check_expr_dict_indexes(value, env, diags);
                check_expr_decimals(target, env, fn_name, diags);
                check_expr_decimals(value, env, fn_name, diags);
                if let Expr::Index { base, index, .. } = target {
                    if let Some((_, vt)) = check_dict_index(base, index, env, diags) {
                        if let Some(val_ty) = infer_expr_type_env(value, env) {
                            if !types_compatible(&vt.name, &val_ty) {
                                diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "E0215",
                                    message: format!(
                                        "dictionary value type mismatch in '{}': expected '{}', found '{}'",
                                        fn_name, vt.name, val_ty
                                    ),
                                    span: value.span(),
                                });
                            }
                        }
                    }
                } else if let Some((kt, vt)) = lookup_dict_type(target, env) {
                    check_dict_expr(value, Some((&kt, &vt)), diags);
                } else {
                    check_dict_expr(value, None, diags);
                }
                if mode == StmtMode::Action && *saw_interaction {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0202",
                        message: format!(
                            "CEI/reentrancy violation in action '{}': state mutation after external interaction",
                            fn_name
                        ),
                        span: *span,
                    });
                }
                if let (Some(td), Some(vd)) = (expr_decimals(target, env), expr_decimals(value, env)) {
                    if td != vd {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0204",
                            message: format!(
                                "unit mismatch in '{}': cannot assign Amount(decimals: {}) to Amount(decimals: {})",
                                fn_name, vd, td
                            ),
                            span: *span,
                        });
                    }
                }
            }
            Stmt::Transfer { amount, from, to, span } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                check_expr_dict_indexes(amount, env, diags);
                check_expr_decimals(amount, env, fn_name, diags);
                check_resource_decimals(amount, Some(from), Some(to), env, fn_name, *span, diags);
                *saw_interaction = true;
            }
            Stmt::Mint { amount, to, span } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                check_expr_dict_indexes(amount, env, diags);
                check_expr_decimals(amount, env, fn_name, diags);
                check_resource_decimals(amount, None, Some(to), env, fn_name, *span, diags);
                if mode == StmtMode::Action && *saw_interaction {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0202",
                        message: format!("CEI violation in '{}': mint after external interaction", fn_name),
                        span: *span,
                    });
                }
            }
            Stmt::Burn { amount, from, span } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                check_expr_dict_indexes(amount, env, diags);
                check_expr_decimals(amount, env, fn_name, diags);
                check_resource_decimals(amount, Some(from), None, env, fn_name, *span, diags);
                if mode == StmtMode::Action && *saw_interaction {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0202",
                        message: format!("CEI violation in '{}': burn after external interaction", fn_name),
                        span: *span,
                    });
                }
            }
            Stmt::Create { fields, span, .. } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                for (_, val) in fields {
                    check_expr_dict_indexes(val, env, diags);
                    check_expr_decimals(val, env, fn_name, diags);
                }
            }
            Stmt::Destroy { target, span } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                if mode == StmtMode::Action && *saw_interaction {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0202",
                        message: format!("CEI violation in '{}': destroy after external interaction", fn_name),
                        span: *span,
                    });
                }
                let name = fmt_expr(target);
                if !destroyed.insert(name.clone()) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0203",
                        message: format!("linear resource '{}' destroyed more than once", name),
                        span: *span,
                    });
                }
            }
            Stmt::Call { args, span, .. } => {
                if mode == StmtMode::View {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0206",
                        message: format!(
                            "view '{}' must be pure and cannot mutate state or call externally",
                            fn_name
                        ),
                        span: *span,
                    });
                    continue;
                }
                for arg in args {
                    check_expr_dict_indexes(arg, env, diags);
                    check_expr_decimals(arg, env, fn_name, diags);
                }
                *saw_interaction = true;
            }
            Stmt::Fail { reason, .. } => {
                check_expr_dict_indexes(reason, env, diags);
                check_expr_decimals(reason, env, fn_name, diags);
            }
            Stmt::Return { value: Some(v), .. } => {
                check_dict_expr(v, None, diags);
                check_expr_dict_indexes(v, env, diags);
                check_expr_decimals(v, env, fn_name, diags);
            }
            Stmt::Return { value: None, .. } => {}
            Stmt::Expr { expr, .. } => {
                check_dict_expr(expr, None, diags);
                check_expr_dict_indexes(expr, env, diags);
                check_expr_decimals(expr, env, fn_name, diags);
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                check_expr_dict_indexes(cond, env, diags);
                check_expr_decimals(cond, env, fn_name, diags);

                // Branch-join semantics for CEI (E0202) and double-destroy (E0203)
                let saw_before = *saw_interaction;
                let destroyed_before = destroyed.clone();

                let mut then_env = env.clone();
                let mut saw_then = saw_before;
                let mut destroyed_then = destroyed_before.clone();
                check_stmts_recursive(
                    then_body,
                    fn_name,
                    mode,
                    &mut then_env,
                    mut_params,
                    immut_params,
                    &mut saw_then,
                    &mut destroyed_then,
                    diags,
                );

                let mut else_env = env.clone();
                let mut saw_else = saw_before;
                let mut destroyed_else = destroyed_before;
                check_stmts_recursive(
                    else_body,
                    fn_name,
                    mode,
                    &mut else_env,
                    mut_params,
                    immut_params,
                    &mut saw_else,
                    &mut destroyed_else,
                    diags,
                );

                *saw_interaction = saw_then || saw_else;
                *destroyed = destroyed_then.union(&destroyed_else).cloned().collect();
            }
            Stmt::For { var, iter, body, span } => {
                check_expr_dict_indexes(iter, env, diags);
                check_expr_decimals(iter, env, fn_name, diags);

                let loop_elem_ty = validate_bounded_for_iter(iter, env);
                if loop_elem_ty.is_none() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0216",
                        message: format!(
                            "unsupported 'for' loop iterator in '{}': only fixed-length Array<T, N> (N <= 64) or bounded integer constant (<= 64) is supported",
                            fn_name
                        ),
                        span: *span,
                    });
                }

                let mut loop_env = env.clone();
                if let Some(elem_te) = loop_elem_ty {
                    if let Some(d) = elem_te.decimals {
                        loop_env.var_decimals.insert(var.clone(), d);
                    }
                    loop_env.record_vars.insert(var.clone(), elem_te.name.clone());
                    loop_env.scalar_locals.insert(var.clone(), elem_te.name.clone());
                    loop_env.local_type_exprs.insert(var.clone(), elem_te);
                }

                check_stmts_recursive(
                    body,
                    fn_name,
                    mode,
                    &mut loop_env,
                    mut_params,
                    immut_params,
                    saw_interaction,
                    destroyed,
                    diags,
                );
            }
        }
    }
}

fn validate_bounded_for_iter(iter: &Expr, env: &CheckEnv<'_>) -> Option<TypeExpr> {
    if let Expr::Int(v, span) = iter {
        let (digits, _) = zork_ir::mir::split_int_suffix(v);
        if let Ok(n) = digits.parse::<u64>() {
            if n <= 64 {
                return Some(TypeExpr {
                    name: "u64".to_string(),
                    args: vec![],
                    decimals: None,
                    span: *span,
                });
            }
        }
        return None;
    }
    if let Expr::Ident(name, span) = iter {
        if let Some(&n) = env.const_int_values.get(name) {
            if n <= 64 {
                return Some(TypeExpr {
                    name: "u64".to_string(),
                    args: vec![],
                    decimals: None,
                    span: *span,
                });
            }
        }
    }
    if let Some(te) = infer_full_type_expr(iter, env) {
        if te.name == "Array" && te.args.len() >= 2 {
            if let Ok(n) = te.args[1].name.parse::<u64>() {
                if n <= 64 {
                    return Some(te.args[0].clone());
                }
            }
        }
    }
    None
}

fn root_ident(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Ident(n, _) => Some(n.as_str()),
        Expr::FieldAccess { base, .. } | Expr::Index { base, .. } => root_ident(base),
        _ => None,
    }
}

fn check_resource_decimals(
    amount: &Expr,
    from: Option<&Expr>,
    to: Option<&Expr>,
    env: &CheckEnv<'_>,
    fn_name: &str,
    span: zork_diagnostics::Span,
    diags: &mut Vec<Diagnostic>,
) {
    let amt_dec = expr_decimals(amount, env);
    let from_dec = from.and_then(|e| resource_target_decimals(e, env));
    let to_dec = to.and_then(|e| resource_target_decimals(e, env));
    if let (Some(fd), Some(td)) = (from_dec, to_dec) {
        if fd != td {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "E0204",
                message: format!(
                    "unit mismatch in '{}': cannot transfer between resources with decimals {} and {}",
                    fn_name, fd, td
                ),
                span,
            });
            return;
        }
    }
    if let Some(ad) = amt_dec {
        for target_dec in [from_dec, to_dec].into_iter().flatten() {
            if ad != target_dec {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0204",
                    message: format!(
                        "unit mismatch in '{}': amount has decimals {} but resource expects decimals {}",
                        fn_name, ad, target_dec
                    ),
                    span,
                });
                return;
            }
        }
    }
}

fn resource_target_decimals(expr: &Expr, env: &CheckEnv<'_>) -> Option<u8> {
    match expr {
        Expr::Ident(name, _) => {
            let rec_ty = env.record_vars.get(name)?;
            env.resource_balance_decimals.get(rec_ty).copied()
        }
        Expr::FieldAccess { .. } | Expr::Index { .. } => expr_decimals(expr, env),
        _ => None,
    }
}

fn validate_implements(
    contract: &Contract,
    interfaces: &[InterfaceDecl],
    diags: &mut Vec<Diagnostic>,
) {
    for iface_name in &contract.implements {
        let Some(iface) = interfaces.iter().find(|i| &i.name == iface_name) else {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "E0219",
                message: format!(
                    "contract '{}' implements undeclared interface '{}'",
                    contract.name, iface_name
                ),
                span: contract.span,
            });
            continue;
        };
        for method in &iface.methods {
            if method.is_view {
                let found = contract.items.iter().find_map(|item| match item {
                    ContractItem::View(v) if v.name == method.name => Some(v),
                    _ => None,
                });
                let Some(view) = found else {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0219",
                        message: format!(
                            "contract '{}' missing view '{}' required by interface '{}'",
                            contract.name, method.name, iface.name
                        ),
                        span: contract.span,
                    });
                    continue;
                };
                if view.params.len() != method.params.len() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0219",
                        message: format!(
                            "view '{}' in contract '{}' has {} parameter(s), but interface '{}' expects {}",
                            view.name,
                            contract.name,
                            view.params.len(),
                            iface.name,
                            method.params.len()
                        ),
                        span: view.span,
                    });
                }
                if let Some(exp_ret) = &method.ret_ty {
                    if !types_compatible(&exp_ret.name, &view.ret_ty.name) {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0219",
                            message: format!(
                                "view '{}' in contract '{}' returns '{}', but interface '{}' expects '{}'",
                                view.name,
                                contract.name,
                                view.ret_ty.name,
                                iface.name,
                                exp_ret.name
                            ),
                            span: view.span,
                        });
                    }
                }
            } else {
                let found = contract.items.iter().find_map(|item| match item {
                    ContractItem::Action(a) if a.name == method.name => Some(a),
                    _ => None,
                });
                let Some(action) = found else {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0219",
                        message: format!(
                            "contract '{}' missing action '{}' required by interface '{}'",
                            contract.name, method.name, iface.name
                        ),
                        span: contract.span,
                    });
                    continue;
                };
                if action.params.len() != method.params.len() {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0219",
                        message: format!(
                            "action '{}' in contract '{}' has {} parameter(s), but interface '{}' expects {}",
                            action.name,
                            contract.name,
                            action.params.len(),
                            iface.name,
                            method.params.len()
                        ),
                        span: action.span,
                    });
                }
            }
        }
    }
}

fn infer_full_type_expr(expr: &Expr, env: &CheckEnv<'_>) -> Option<TypeExpr> {
    match expr {
        Expr::Ident(n, _) => env
            .local_type_exprs
            .get(n)
            .cloned()
            .or_else(|| env.const_types.get(n).cloned()),
        Expr::FieldAccess { base, field, span } => {
            if let Expr::Ident(ename, _) = base.as_ref() {
                if env.enum_names.contains(ename) && !env.local_type_exprs.contains_key(ename) {
                    return Some(TypeExpr {
                        name: ename.clone(),
                        args: vec![],
                        decimals: None,
                        span: *span,
                    });
                }
            }
            let base_ty = infer_full_type_expr(base, env)?;
            env.record_field_types.get(&(base_ty.name, field.clone())).cloned()
        }
        Expr::Index { base, .. } => {
            let base_ty = infer_full_type_expr(base, env)?;
            if is_dict_type(&base_ty) && base_ty.args.len() == 2 {
                Some(base_ty.args[1].clone())
            } else if matches!(base_ty.name.as_str(), "Array" | "List") && !base_ty.args.is_empty() {
                Some(base_ty.args[0].clone())
            } else {
                None
            }
        }
        Expr::Call { name, .. } => env.helper_ret_types.get(name).cloned(),
        Expr::Old(inner, _) => infer_full_type_expr(inner, env),
        Expr::Binary { op, left, right, span } => match op {
            BinOp::Eq
            | BinOp::NotEq
            | BinOp::Lt
            | BinOp::LtEq
            | BinOp::Gt
            | BinOp::GtEq
            | BinOp::And
            | BinOp::Or => Some(TypeExpr {
                name: "Bool".to_string(),
                args: vec![],
                decimals: None,
                span: *span,
            }),
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                let lt = infer_full_type_expr(left, env);
                let rt = infer_full_type_expr(right, env);
                match (lt, rt) {
                    (Some(l), Some(r)) => {
                        if l.decimals.is_some() {
                            Some(l)
                        } else if r.decimals.is_some() {
                            Some(r)
                        } else {
                            Some(l)
                        }
                    }
                    (Some(l), None) => Some(l),
                    (None, Some(r)) => Some(r),
                    (None, None) => None,
                }
            }
        },
        _ => None,
    }
}

fn expr_decimals(expr: &Expr, env: &CheckEnv<'_>) -> Option<u8> {
    match expr {
        Expr::Ident(n, _) => env
            .var_decimals
            .get(n)
            .copied()
            .or_else(|| env.const_types.get(n).and_then(|t| t.decimals)),
        Expr::FieldAccess { base, field, .. } => {
            let base_ty = infer_full_type_expr(base, env)?;
            env.scoped_decimals.get(&(base_ty.name, field.clone())).copied()
        }
        Expr::Index { base, .. } => {
            let base_ty = infer_full_type_expr(base, env)?;
            if is_dict_type(&base_ty) && base_ty.args.len() == 2 {
                base_ty.args[1].decimals
            } else if matches!(base_ty.name.as_str(), "Array" | "List") && !base_ty.args.is_empty() {
                base_ty.args[0].decimals
            } else {
                None
            }
        }
        Expr::Old(inner, _) => expr_decimals(inner, env),
        Expr::Call { name, .. } => env.helper_ret_types.get(name).and_then(|t| t.decimals),
        Expr::Binary { op, left, right, .. } => match op {
            BinOp::Add | BinOp::Sub => {
                let ld = expr_decimals(left, env);
                let rd = expr_decimals(right, env);
                match (ld, rd) {
                    (Some(d1), Some(d2)) if d1 == d2 => Some(d1),
                    (Some(_), Some(_)) => None,
                    (Some(d), None) | (None, Some(d)) => Some(d),
                    (None, None) => None,
                }
            }
            BinOp::Mul | BinOp::Div | BinOp::Rem => {
                let ld = expr_decimals(left, env);
                let rd = expr_decimals(right, env);
                match (ld, rd) {
                    (Some(d1), Some(d2)) if d1 == d2 => Some(d1),
                    (Some(_), Some(_)) => None,
                    (Some(d), None) | (None, Some(d)) => Some(d),
                    (None, None) => None,
                }
            }
            _ => None,
        },
        _ => None,
    }
}

fn check_expr_decimals(
    expr: &Expr,
    env: &CheckEnv<'_>,
    fn_name: &str,
    diags: &mut Vec<Diagnostic>,
) {
    match expr {
        Expr::Binary { op, left, right, span } => {
            check_expr_decimals(left, env, fn_name, diags);
            check_expr_decimals(right, env, fn_name, diags);
            if matches!(
                op,
                BinOp::Add
                    | BinOp::Sub
                    | BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq
            ) {
                if let (Some(ld), Some(rd)) = (expr_decimals(left, env), expr_decimals(right, env)) {
                    if ld != rd {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0204",
                            message: format!(
                                "unit mismatch in '{}': cannot combine Amount(decimals: {}) with Amount(decimals: {})",
                                fn_name, ld, rd
                            ),
                            span: *span,
                        });
                    }
                }
            }
        }
        Expr::Not(inner, _) | Expr::Old(inner, _) | Expr::FieldAccess { base: inner, .. } => {
            check_expr_decimals(inner, env, fn_name, diags);
        }
        Expr::Index { base, index, .. } => {
            check_expr_decimals(base, env, fn_name, diags);
            check_expr_decimals(index, env, fn_name, diags);
        }
        Expr::Call { args, .. } => {
            for arg in args {
                check_expr_decimals(arg, env, fn_name, diags);
            }
        }
        Expr::DictLiteral { entries, .. } => {
            for (k, v) in entries {
                check_expr_decimals(k, env, fn_name, diags);
                check_expr_decimals(v, env, fn_name, diags);
            }
        }
        _ => {}
    }
}

fn fmt_type_expr(ty: &TypeExpr) -> String {
    if ty.args.is_empty() && ty.decimals.is_none() {
        return ty.name.clone();
    }
    let mut parts: Vec<String> = ty.args.iter().map(fmt_type_expr).collect();
    if let Some(d) = ty.decimals {
        parts.push(format!("decimals: {d}"));
    }
    format!("{}<{}>", ty.name, parts.join(", "))
}

fn parse_scalar_bits(name: &str) -> Option<(u16, bool)> {
    match name {
        "u8" => Some((8, false)),
        "u16" => Some((16, false)),
        "u32" => Some((32, false)),
        "u64" => Some((64, false)),
        "u128" => Some((128, false)),
        "u256" => Some((256, false)),
        "i8" => Some((8, true)),
        "i16" => Some((16, true)),
        "i32" => Some((32, true)),
        "i64" => Some((64, true)),
        "i128" => Some((128, true)),
        "i256" => Some((256, true)),
        _ => None,
    }
}

fn build_field_meta(record_name: &str, f: &Field, enum_names: &HashSet<String>) -> ZirFieldMeta {
    let mut bits = None;
    let mut is_signed = false;
    let mut array_len = None;
    let mut key_ty = None;
    let mut val_ty = None;

    if let Some((b, s)) = parse_scalar_bits(&f.ty.name) {
        bits = Some(b);
        is_signed = s;
    } else if f.ty.name == "Amount" {
        if let Some(inner) = f.ty.args.first() {
            if let Some((b, s)) = parse_scalar_bits(&inner.name) {
                bits = Some(b);
                is_signed = s;
            }
        } else {
            bits = Some(128);
        }
    } else if enum_names.contains(&f.ty.name) {
        bits = Some(8);
    } else if f.ty.name == "Array" && f.ty.args.len() >= 2 {
        val_ty = Some(fmt_type_expr(&f.ty.args[0]));
        array_len = f.ty.args[1].name.parse::<u64>().ok();
    } else if f.ty.name == "List" && !f.ty.args.is_empty() {
        val_ty = Some(fmt_type_expr(&f.ty.args[0]));
    } else if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
        key_ty = Some(fmt_type_expr(&f.ty.args[0]));
        val_ty = Some(fmt_type_expr(&f.ty.args[1]));
    }

    ZirFieldMeta {
        record_name: record_name.to_string(),
        field_name: f.name.clone(),
        full_ty: fmt_type_expr(&f.ty),
        bits,
        is_signed,
        array_len,
        key_ty,
        val_ty,
    }
}

fn lower_stmts_to_zir(stmts: &[Stmt]) -> Vec<ZirInstr> {
    let mut out = Vec::new();
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, value, .. } => {
                out.push(ZirInstr::Let {
                    name: name.clone(),
                    expr: fmt_expr(value),
                });
            }
            Stmt::Assign { target, value, .. } => {
                out.push(ZirInstr::Assign {
                    target: fmt_expr(target),
                    expr: fmt_expr(value),
                });
            }
            Stmt::Transfer { amount, from, to, .. } => {
                out.push(ZirInstr::Transfer {
                    amount: fmt_expr(amount),
                    from: fmt_expr(from),
                    to: fmt_expr(to),
                });
            }
            Stmt::Mint { amount, to, .. } => {
                out.push(ZirInstr::Mint {
                    amount: fmt_expr(amount),
                    to: fmt_expr(to),
                });
            }
            Stmt::Burn { amount, from, .. } => {
                out.push(ZirInstr::Burn {
                    amount: fmt_expr(amount),
                    from: fmt_expr(from),
                });
            }
            Stmt::Create { type_name, .. } => {
                out.push(ZirInstr::Create {
                    type_name: type_name.clone(),
                });
            }
            Stmt::Destroy { target, .. } => {
                out.push(ZirInstr::Destroy {
                    target: fmt_expr(target),
                });
            }
            Stmt::Call { target, args, .. } => {
                if args.is_empty() {
                    out.push(ZirInstr::ExternalCall {
                        target: target.clone(),
                    });
                } else {
                    out.push(ZirInstr::CallWithArgs {
                        target: target.clone(),
                        args: args.iter().map(fmt_expr).collect(),
                    });
                }
            }
            Stmt::Fail { reason, .. } => {
                out.push(ZirInstr::Fail {
                    reason: fmt_expr(reason),
                });
            }
            Stmt::Return { value, .. } => {
                out.push(ZirInstr::Return {
                    value: value.as_ref().map(fmt_expr),
                });
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                out.push(ZirInstr::If {
                    cond: fmt_expr(cond),
                    then_effects: lower_stmts_to_zir(then_body),
                    else_effects: lower_stmts_to_zir(else_body),
                });
            }
            Stmt::For { body, .. } => {
                out.extend(lower_stmts_to_zir(body));
            }
            Stmt::Expr { expr: Expr::Call { name, args, .. }, .. } => {
                out.push(ZirInstr::CallWithArgs {
                    target: name.clone(),
                    args: args.iter().map(fmt_expr).collect(),
                });
            }
            Stmt::Expr { .. } => {}
        }
    }
    out
}

pub fn fmt_expr(expr: &Expr) -> String {
    match expr {
        Expr::Ident(n, _) => n.clone(),
        Expr::Caller(_) => "caller".into(),
        Expr::Owner(_) => "owner".into(),
        Expr::Int(v, _) | Expr::Decimal(v, _) | Expr::Hex(v, _) => v.clone(),
        Expr::Str(v, _) => format!("\"{v}\""),
        Expr::Bool(b, _) => b.to_string(),
        Expr::FieldAccess { base, field, .. } => format!("{}.{field}", fmt_expr(base)),
        Expr::Index { base, index, .. } => format!("{}[{}]", fmt_expr(base), fmt_expr(index)),
        Expr::Binary { op, left, right, .. } => {
            let s = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Rem => "%",
                BinOp::Eq => "==",
                BinOp::NotEq => "!=",
                BinOp::Lt => "<",
                BinOp::LtEq => "<=",
                BinOp::Gt => ">",
                BinOp::GtEq => ">=",
                BinOp::And => "and",
                BinOp::Or => "or",
            };
            format!("({} {s} {})", fmt_expr(left), fmt_expr(right))
        }
        Expr::Not(inner, _) => format!("not {}", fmt_expr(inner)),
        Expr::Old(inner, _) => format!("old({})", fmt_expr(inner)),
        Expr::Call { name, args, .. } => {
            let a: Vec<String> = args.iter().map(fmt_expr).collect();
            format!("{name}({})", a.join(", "))
        }
        Expr::DictLiteral { entries, .. } => {
            let e: Vec<String> = entries.iter().map(|(k, v)| format!("{}: {}", fmt_expr(k), fmt_expr(v))).collect();
            format!("{{{}}}", e.join(", "))
        }
    }
}

pub fn is_dict_type(ty: &TypeExpr) -> bool {
    matches!(ty.name.as_str(), "Map" | "Dict")
}

fn validate_dict_type(ty: &TypeExpr, diags: &mut Vec<Diagnostic>) {
    if is_dict_type(ty) && ty.args.len() != 2 {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "E0211",
            message: format!(
                "dictionary type '{}' expects exactly 2 type arguments <Key, Value>, found {}",
                ty.name,
                ty.args.len()
            ),
            span: ty.span,
        });
    }
    for arg in &ty.args {
        validate_dict_type(arg, diags);
    }
}

fn infer_expr_type(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::Int(v, _) => {
            let (_, suffix) = zork_ir::mir::split_int_suffix(v);
            Some(match suffix {
                Some("u8") => "u8",
                Some("u16") => "u16",
                Some("u32") => "u32",
                Some("u64") => "u64",
                Some("u128") => "u128",
                Some("u256") => "u256",
                Some("i8") => "i8",
                Some("i16") => "i16",
                Some("i32") => "i32",
                Some("i64") => "i64",
                Some("i128") => "i128",
                Some("i256") => "i256",
                _ => "u256",
            })
        }
        Expr::Decimal(_, _) => Some("Decimal"),
        Expr::Str(_, _) => Some("String"),
        Expr::Bool(_, _) => Some("Bool"),
        Expr::Caller(_) | Expr::Owner(_) => Some("Address"),
        Expr::Hex(_, _) => Some("Bytes"),
        Expr::DictLiteral { .. } => Some("Map"),
        _ => None,
    }
}

fn is_int_type_name(name: &str) -> bool {
    matches!(
        name,
        "u8" | "u16" | "u32" | "u64" | "u128" | "u256" | "i8" | "i16" | "i32" | "i64" | "i128" | "i256" | "Amount"
    )
}

fn types_compatible(expected: &str, found: &str) -> bool {
    if expected == found {
        return true;
    }
    if is_int_type_name(expected) && is_int_type_name(found) {
        return true;
    }
    if matches!(expected, "Map" | "Dict") && matches!(found, "Map" | "Dict") {
        return true;
    }
    false
}

fn check_dict_expr(expr: &Expr, expected: Option<(&TypeExpr, &TypeExpr)>, diags: &mut Vec<Diagnostic>) {
    if let Expr::DictLiteral { entries, .. } = expr {
        let mut inferred_key: Option<String> = expected.map(|(k, _)| k.name.clone());
        let mut inferred_val: Option<String> = expected.map(|(_, v)| v.name.clone());
        for (k, v) in entries {
            if let Some(kt) = infer_expr_type(k) {
                if let Some(ref exp_k) = inferred_key {
                    if !types_compatible(exp_k, kt) {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0212",
                            message: format!(
                                "dictionary key type mismatch: expected '{}', found '{}'",
                                exp_k, kt
                            ),
                            span: k.span(),
                        });
                    }
                } else {
                    inferred_key = Some(kt.to_string());
                }
            }
            if let Some(vt) = infer_expr_type(v) {
                if let Some(ref exp_v) = inferred_val {
                    if !types_compatible(exp_v, vt) {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0213",
                            message: format!(
                                "dictionary value type mismatch: expected '{}', found '{}'",
                                exp_v, vt
                            ),
                            span: v.span(),
                        });
                    }
                } else {
                    inferred_val = Some(vt.to_string());
                }
            }
            let nested_expected = expected.and_then(|(_, vt)| {
                if is_dict_type(vt) && vt.args.len() == 2 {
                    Some((&vt.args[0], &vt.args[1]))
                } else {
                    None
                }
            });
            check_dict_expr(v, nested_expected, diags);
        }
    }
}

fn infer_expr_type_env(expr: &Expr, env: &CheckEnv<'_>) -> Option<String> {
    match expr {
        Expr::Ident(name, _) => {
            if env.locals.contains_key(name) {
                Some("Map".to_string())
            } else {
                env.scalar_locals
                    .get(name)
                    .cloned()
                    .or_else(|| env.const_types.get(name).map(|t| t.name.clone()))
            }
        }
        Expr::FieldAccess { base, field, .. } => {
            if let Expr::Ident(ename, _) = base.as_ref() {
                if env.enum_names.contains(ename) && !env.local_type_exprs.contains_key(ename) {
                    return Some(ename.clone());
                }
            }
            let base_ty = infer_full_type_expr(base, env)?;
            env.record_field_types
                .get(&(base_ty.name, field.clone()))
                .map(|t| t.name.clone())
        }
        Expr::Index { base, .. } => {
            let base_ty = infer_full_type_expr(base, env)?;
            if is_dict_type(&base_ty) && base_ty.args.len() == 2 {
                Some(base_ty.args[1].name.clone())
            } else if matches!(base_ty.name.as_str(), "Array" | "List") && !base_ty.args.is_empty() {
                Some(base_ty.args[0].name.clone())
            } else {
                None
            }
        }
        Expr::Call { name, .. } => env.helper_ret_types.get(name).map(|t| t.name.clone()),
        _ => infer_expr_type(expr).map(|s| s.to_string()),
    }
}

fn infer_dict_type_expr(expr: &Expr, env: &CheckEnv<'_>) -> Option<TypeExpr> {
    match expr {
        Expr::DictLiteral { entries, span } => {
            let (k, v) = entries.first()?;
            let kt = infer_expr_type_env(k, env)?;
            let vt_expr = infer_dict_type_expr(v, env).or_else(|| {
                infer_expr_type_env(v, env).map(|vt| TypeExpr {
                    name: vt,
                    args: vec![],
                    decimals: None,
                    span: v.span(),
                })
            })?;
            Some(TypeExpr {
                name: "Dict".to_string(),
                args: vec![
                    TypeExpr { name: kt, args: vec![], decimals: None, span: k.span() },
                    vt_expr,
                ],
                decimals: None,
                span: *span,
            })
        }
        Expr::Index { base, .. } => {
            let (_, val_ty) = lookup_dict_type(base, env)?;
            if is_dict_type(&val_ty) && val_ty.args.len() == 2 {
                Some(val_ty)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn lookup_dict_type(expr: &Expr, env: &CheckEnv<'_>) -> Option<(TypeExpr, TypeExpr)> {
    match expr {
        Expr::Ident(name, _) => env.locals.get(name).cloned(),
        Expr::FieldAccess { base, field, .. } => {
            if let Some(base_ty) = infer_full_type_expr(base, env) {
                if let Some(kv) = env.fields.get(&(base_ty.name, field.clone())) {
                    return Some(kv.clone());
                }
                return None;
            }
            if let Expr::Ident(bname, _) = base.as_ref() {
                if let Some(rec_ty) = env.record_vars.get(bname) {
                    if let Some(kv) = env.fields.get(&(rec_ty.clone(), field.clone())) {
                        return Some(kv.clone());
                    }
                    // Known record type does not have this dict field — do not leak another entity's field.
                    return None;
                }
            }
            env.fallback_fields.get(field).cloned()
        }
        Expr::Index { base, .. } => {
            let (_, val_ty) = lookup_dict_type(base, env)?;
            if is_dict_type(&val_ty) && val_ty.args.len() == 2 {
                Some((val_ty.args[0].clone(), val_ty.args[1].clone()))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn check_dict_index(
    base: &Expr,
    index: &Expr,
    env: &CheckEnv<'_>,
    diags: &mut Vec<Diagnostic>,
) -> Option<(TypeExpr, TypeExpr)> {
    let (kt, vt) = lookup_dict_type(base, env)?;
    if let Some(idx_ty) = infer_expr_type_env(index, env) {
        if !types_compatible(&kt.name, &idx_ty) {
            diags.push(Diagnostic {
                severity: Severity::Error,
                code: "E0214",
                message: format!(
                    "dictionary index key type mismatch: expected '{}', found '{}'",
                    kt.name, idx_ty
                ),
                span: index.span(),
            });
        }
    }
    Some((kt, vt))
}

fn check_expr_dict_indexes(expr: &Expr, env: &CheckEnv<'_>, diags: &mut Vec<Diagnostic>) {
    match expr {
        Expr::Index { base, index, .. } => {
            check_expr_dict_indexes(base, env, diags);
            check_expr_dict_indexes(index, env, diags);
            check_dict_index(base, index, env, diags);
        }
        Expr::FieldAccess { base, .. } => check_expr_dict_indexes(base, env, diags),
        Expr::Binary { left, right, .. } => {
            check_expr_dict_indexes(left, env, diags);
            check_expr_dict_indexes(right, env, diags);
        }
        Expr::Not(inner, _) | Expr::Old(inner, _) => check_expr_dict_indexes(inner, env, diags),
        Expr::Call { args, .. } => {
            for a in args {
                check_expr_dict_indexes(a, env, diags);
            }
        }
        Expr::DictLiteral { entries, .. } => {
            for (k, v) in entries {
                check_expr_dict_indexes(k, env, diags);
                check_expr_dict_indexes(v, env, diags);
            }
        }
        _ => {}
    }
}

/// Merges non-conflicting type, constant, role, event, error, and helper declarations
/// from imported contracts into `target`. Existing declarations in `target` take precedence.
pub fn merge_imported_contracts(target: &mut Contract, imported: &[Contract]) {
    let mut existing_consts = HashSet::new();
    let mut existing_roles = HashSet::new();
    let mut existing_types = HashSet::new();
    let mut existing_events = HashSet::new();
    let mut existing_errors = HashSet::new();
    let mut existing_helpers = HashSet::new();

    for item in &target.items {
        match item {
            ContractItem::Const(c) => { existing_consts.insert(c.name.clone()); }
            ContractItem::Role(r) => { existing_roles.insert(r.name.clone()); }
            ContractItem::Enum(e) => { existing_types.insert(e.name.clone()); }
            ContractItem::Entity(e) => { existing_types.insert(e.name.clone()); }
            ContractItem::Resource(r) => { existing_types.insert(r.name.clone()); }
            ContractItem::Struct(s) => { existing_types.insert(s.name.clone()); }
            ContractItem::Event(e) => { existing_events.insert(e.name.clone()); }
            ContractItem::Error(e) => { existing_errors.insert(e.name.clone()); }
            ContractItem::Helper(h) => { existing_helpers.insert(h.name.clone()); }
            _ => {}
        }
    }

    let mut to_prepend = Vec::new();
    for imp in imported {
        for item in &imp.items {
            match item {
                ContractItem::Const(c) if existing_consts.insert(c.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Role(r) if existing_roles.insert(r.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Enum(e) if existing_types.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Entity(e) if existing_types.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Resource(r) if existing_types.insert(r.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Struct(s) if existing_types.insert(s.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Event(e) if existing_events.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Error(e) if existing_errors.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Helper(h) if existing_helpers.insert(h.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                _ => {}
            }
        }
    }

    if !to_prepend.is_empty() {
        to_prepend.append(&mut target.items);
        target.items = to_prepend;
    }
}

/// Validates that every typed integer literal (`u8`..`u256`, `i8`..`i256`) fits within
/// its declared bit width and signedness (emitting `E0221` on overflow or negative unsigned).
fn check_contract_int_literal_ranges(contract: &Contract, diags: &mut Vec<Diagnostic>) {
    for item in &contract.items {
        match item {
            ContractItem::Const(c) => check_expr_int_literal_ranges(&c.value, diags),
            ContractItem::Role(r) => check_expr_int_literal_ranges(&r.target, diags),
            ContractItem::Enum(_) | ContractItem::Event(_) | ContractItem::Error(_) => {}
            ContractItem::Entity(e) => {
                for seed in &e.seeds {
                    check_expr_int_literal_ranges(seed, diags);
                }
                for f in &e.fields {
                    if let Some(def) = &f.default {
                        check_expr_int_literal_ranges(def, diags);
                    }
                }
            }
            ContractItem::Resource(r) => {
                for f in &r.fields {
                    if let Some(def) = &f.default {
                        check_expr_int_literal_ranges(def, diags);
                    }
                }
            }
            ContractItem::Struct(s) => {
                for f in &s.fields {
                    if let Some(def) = &f.default {
                        check_expr_int_literal_ranges(def, diags);
                    }
                }
            }
            ContractItem::Invariant(inv) => check_expr_int_literal_ranges(&inv.condition, diags),
            ContractItem::Init(init) => {
                for req in &init.requires {
                    check_expr_int_literal_ranges(&req.condition, diags);
                    if let Some(err) = &req.error {
                        check_expr_int_literal_ranges(err, diags);
                    }
                }
                check_stmts_int_literal_ranges(&init.body, diags);
            }
            ContractItem::Action(a) => {
                if let Some(AuthClause::Expr(e)) = &a.by {
                    check_expr_int_literal_ranges(e, diags);
                }
                if let Some(auto) = &a.automated {
                    check_expr_int_literal_ranges(&auto.interval, diags);
                    if let Some(cond) = &auto.condition {
                        check_expr_int_literal_ranges(cond, diags);
                    }
                }
                for req in &a.requires {
                    check_expr_int_literal_ranges(&req.condition, diags);
                    if let Some(err) = &req.error {
                        check_expr_int_literal_ranges(err, diags);
                    }
                }
                check_stmts_int_literal_ranges(&a.body, diags);
                for ens in &a.ensures {
                    check_expr_int_literal_ranges(ens, diags);
                }
                for em in &a.emits {
                    for arg in &em.args {
                        check_expr_int_literal_ranges(arg, diags);
                    }
                }
            }
            ContractItem::View(v) => check_stmts_int_literal_ranges(&v.body, diags),
            ContractItem::Helper(h) => check_stmts_int_literal_ranges(&h.body, diags),
        }
    }
}

fn check_stmts_int_literal_ranges(stmts: &[Stmt], diags: &mut Vec<Diagnostic>) {
    for stmt in stmts {
        match stmt {
            Stmt::Let { value, .. } => check_expr_int_literal_ranges(value, diags),
            Stmt::Assign { target, value, .. } => {
                check_expr_int_literal_ranges(target, diags);
                check_expr_int_literal_ranges(value, diags);
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                check_expr_int_literal_ranges(cond, diags);
                check_stmts_int_literal_ranges(then_body, diags);
                check_stmts_int_literal_ranges(else_body, diags);
            }
            Stmt::For { iter, body, .. } => {
                check_expr_int_literal_ranges(iter, diags);
                check_stmts_int_literal_ranges(body, diags);
            }
            Stmt::Transfer { amount, from, to, .. } => {
                check_expr_int_literal_ranges(amount, diags);
                check_expr_int_literal_ranges(from, diags);
                check_expr_int_literal_ranges(to, diags);
            }
            Stmt::Mint { amount, to, .. } => {
                check_expr_int_literal_ranges(amount, diags);
                check_expr_int_literal_ranges(to, diags);
            }
            Stmt::Burn { amount, from, .. } => {
                check_expr_int_literal_ranges(amount, diags);
                check_expr_int_literal_ranges(from, diags);
            }
            Stmt::Create { fields, .. } => {
                for (_, val) in fields {
                    check_expr_int_literal_ranges(val, diags);
                }
            }
            Stmt::Destroy { target, .. } => check_expr_int_literal_ranges(target, diags),
            Stmt::Call { args, .. } => {
                for arg in args {
                    check_expr_int_literal_ranges(arg, diags);
                }
            }
            Stmt::Fail { reason, .. } => check_expr_int_literal_ranges(reason, diags),
            Stmt::Return { value: Some(v), .. } => check_expr_int_literal_ranges(v, diags),
            Stmt::Return { value: None, .. } => {}
            Stmt::Expr { expr, .. } => check_expr_int_literal_ranges(expr, diags),
        }
    }
}

fn check_expr_int_literal_ranges(expr: &Expr, diags: &mut Vec<Diagnostic>) {
    match expr {
        Expr::Int(v, span) | Expr::Hex(v, span) => {
            validate_typed_int_literal(v, false, *span, diags);
        }
        Expr::Binary { op: BinOp::Sub, left, right, span }
            if matches!(left.as_ref(), Expr::Int(z, _) if z == "0") =>
        {
            match right.as_ref() {
                Expr::Int(v, _) | Expr::Hex(v, _) => {
                    validate_typed_int_literal(v, true, *span, diags);
                }
                other => check_expr_int_literal_ranges(other, diags),
            }
        }
        Expr::Binary { left, right, .. } => {
            check_expr_int_literal_ranges(left, diags);
            check_expr_int_literal_ranges(right, diags);
        }
        Expr::FieldAccess { base: inner, .. }
        | Expr::Not(inner, _)
        | Expr::Old(inner, _) => check_expr_int_literal_ranges(inner, diags),
        Expr::Index { base, index, .. } => {
            check_expr_int_literal_ranges(base, diags);
            check_expr_int_literal_ranges(index, diags);
        }
        Expr::Call { args, .. } => {
            for arg in args {
                check_expr_int_literal_ranges(arg, diags);
            }
        }
        Expr::DictLiteral { entries, .. } => {
            for (k, v) in entries {
                check_expr_int_literal_ranges(k, diags);
                check_expr_int_literal_ranges(v, diags);
            }
        }
        Expr::Ident(..) | Expr::Caller(_) | Expr::Owner(_) | Expr::Decimal(..) | Expr::Str(..) | Expr::Bool(..) => {}
    }
}

fn validate_typed_int_literal(
    raw: &str,
    negated: bool,
    span: zork_diagnostics::Span,
    diags: &mut Vec<Diagnostic>,
) {
    let (digits, Some(suffix)) = zork_ir::mir::split_int_suffix(raw) else {
        return;
    };
    let (is_signed, bits): (bool, u16) = match suffix {
        "u8" => (false, 8),
        "u16" => (false, 16),
        "u32" => (false, 32),
        "u64" => (false, 64),
        "u128" => (false, 128),
        "u256" => (false, 256),
        "i8" => (true, 8),
        "i16" => (true, 16),
        "i32" => (true, 32),
        "i64" => (true, 64),
        "i128" => (true, 128),
        "i256" => (true, 256),
        _ => return,
    };
    let display = if negated {
        format!("-{raw}")
    } else {
        raw.to_string()
    };
    if !is_signed && negated {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "E0221",
            message: format!(
                "negative integer literal '{display}' is invalid for unsigned type {suffix}"
            ),
            span,
        });
        return;
    }
    let Some(mag) = parse_u256_magnitude(digits) else {
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "E0221",
            message: format!(
                "integer literal '{display}' is out of range for {suffix}"
            ),
            span,
        });
        return;
    };
    let max_mag = if is_signed {
        let pos_max = u256_max_signed(bits);
        if negated {
            u256_add_one(pos_max)
        } else {
            pos_max
        }
    } else {
        u256_max_unsigned(bits)
    };
    if mag > max_mag {
        let msg = if is_signed && bits < 128 {
            let min_v = -(1i128 << (bits - 1));
            let max_v = (1i128 << (bits - 1)) - 1;
            format!("integer literal '{display}' is out of range for {suffix} ({min_v}..={max_v})")
        } else if !is_signed && bits < 128 {
            let max_v = (1u128 << bits) - 1;
            format!("integer literal '{display}' is out of range for {suffix} (0..={max_v})")
        } else {
            format!("integer literal '{display}' is out of range for {suffix}")
        };
        diags.push(Diagnostic {
            severity: Severity::Error,
            code: "E0221",
            message: msg,
            span,
        });
    }
}

/// Big-endian `[u64; 4]` unsigned 256-bit magnitude parser (decimal or `0x`-prefixed hex).
fn parse_u256_magnitude(digits: &str) -> Option<[u64; 4]> {
    let trimmed = digits.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut acc = [0u64; 4];
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        for b in hex.bytes() {
            let nibble = match b {
                b'0'..=b'9' => (b - b'0') as u64,
                b'a'..=b'f' => (b - b'a' + 10) as u64,
                b'A'..=b'F' => (b - b'A' + 10) as u64,
                _ => return None,
            };
            if acc[0] >> 60 != 0 {
                return None;
            }
            let c0 = acc[1] >> 60;
            let c1 = acc[2] >> 60;
            let c2 = acc[3] >> 60;
            acc[0] = (acc[0] << 4) | c0;
            acc[1] = (acc[1] << 4) | c1;
            acc[2] = (acc[2] << 4) | c2;
            acc[3] = (acc[3] << 4) | nibble;
        }
        return Some(acc);
    }
    for b in trimmed.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        let mut carry = (b - b'0') as u128;
        for limb in acc.iter_mut().rev() {
            let prod = (*limb as u128) * 10 + carry;
            *limb = prod as u64;
            carry = prod >> 64;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(acc)
}

fn u256_max_unsigned(bits: u16) -> [u64; 4] {
    match bits {
        8 => [0, 0, 0, u8::MAX as u64],
        16 => [0, 0, 0, u16::MAX as u64],
        32 => [0, 0, 0, u32::MAX as u64],
        64 => [0, 0, 0, u64::MAX],
        128 => [0, 0, u64::MAX, u64::MAX],
        256 => [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
        _ => [0, 0, 0, 0],
    }
}

fn u256_max_signed(bits: u16) -> [u64; 4] {
    match bits {
        8 => [0, 0, 0, i8::MAX as u64],
        16 => [0, 0, 0, i16::MAX as u64],
        32 => [0, 0, 0, i32::MAX as u64],
        64 => [0, 0, 0, i64::MAX as u64],
        128 => [0, 0, i64::MAX as u64, u64::MAX],
        256 => [i64::MAX as u64, u64::MAX, u64::MAX, u64::MAX],
        _ => [0, 0, 0, 0],
    }
}

fn u256_add_one(mut x: [u64; 4]) -> [u64; 4] {
    for limb in x.iter_mut().rev() {
        let (next, overflow) = limb.overflowing_add(1);
        *limb = next;
        if !overflow {
            break;
        }
    }
    x
}

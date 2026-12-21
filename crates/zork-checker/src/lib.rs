//! Static safety checker:
//! 1. Mandatory `by` auth declaration on every action
//! 2. Compile-time Checks-Effects-Interactions (CEI) / reentrancy analysis
//! 3. Linear Move-style resource safety (no implicit double-consume / drop)
//! 4. Domain unit consistency (`Amount<T, decimals: N>`)
//! 5. Lowering verified AST -> `ZirModule`

use std::collections::{HashMap, HashSet};

pub mod lower_mir;
pub mod security;

use zork_diagnostics::{Diagnostic, Severity};
use zork_ir::*;
use zork_syntax::ast::*;

pub fn check_program(program: &Program) -> Result<Vec<ZirModule>, Vec<Diagnostic>> {
    let mut modules = Vec::new();
    let mut diags = Vec::new();
    for contract in &program.contracts {
        match check_contract(contract) {
            Ok(m) => modules.push(m),
            Err(mut errs) => diags.append(&mut errs),
        }
    }
    if diags.is_empty() {
        Ok(modules)
    } else {
        Err(diags)
    }
}

pub fn check_contract(contract: &Contract) -> Result<ZirModule, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut entities = Vec::new();
    let mut resources = Vec::new();
    let mut resource_names = HashSet::new();
    let mut entity_names = HashSet::new();
    let mut events = Vec::new();
    let mut invariants = Vec::new();
    let mut actions = Vec::new();
    let mut field_decimals: HashMap<String, u8> = HashMap::new();
    let mut dict_types: HashMap<String, (TypeExpr, TypeExpr)> = HashMap::new();
    let mut dict_fields: HashMap<(String, String), (TypeExpr, TypeExpr)> = HashMap::new();

    for item in &contract.items {
        match item {
            ContractItem::Entity(e) => {
                entity_names.insert(e.name.clone());
                let mut fields = Vec::new();
                for f in &e.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((e.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                    if let Some(d) = f.ty.decimals {
                        field_decimals.insert(f.name.clone(), d);
                    }
                    fields.push(ZirField {
                        name: f.name.clone(),
                        ty: f.ty.name.clone(),
                        decimals: f.ty.decimals,
                    });
                }
                entities.push(ZirRecord { name: e.name.clone(), is_resource: false, fields });
            }
            ContractItem::Resource(r) => {
                resource_names.insert(r.name.clone());
                let mut fields = Vec::new();
                for f in &r.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((r.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                    if let Some(d) = f.ty.decimals {
                        field_decimals.insert(f.name.clone(), d);
                    }
                    fields.push(ZirField {
                        name: f.name.clone(),
                        ty: f.ty.name.clone(),
                        decimals: f.ty.decimals,
                    });
                }
                resources.push(ZirRecord { name: r.name.clone(), is_resource: true, fields });
            }
            ContractItem::Struct(s) => {
                for f in &s.fields {
                    validate_dict_type(&f.ty, &mut diags);
                    if is_dict_type(&f.ty) && f.ty.args.len() == 2 {
                        let kv = (f.ty.args[0].clone(), f.ty.args[1].clone());
                        dict_fields.insert((s.name.clone(), f.name.clone()), kv.clone());
                        dict_types.insert(f.name.clone(), kv);
                        if let Some(def) = &f.default {
                            check_dict_expr(def, Some((&f.ty.args[0], &f.ty.args[1])), &mut diags);
                        }
                    }
                }
            }
            ContractItem::Event(ev) => {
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
                events.push(ZirEvent {
                    name: ev.name.clone(),
                    fields: ev
                        .params
                        .iter()
                        .map(|p| ZirField { name: p.name.clone(), ty: p.ty.name.clone(), decimals: p.ty.decimals })
                        .collect(),
                });
            }
            ContractItem::Invariant(inv) => {
                invariants.push(ZirInvariant {
                    name: inv.name.clone(),
                    condition: fmt_expr(&inv.condition),
                });
            }
            _ => {}
        }
    }

    for item in &contract.items {
        if let ContractItem::Action(action) = item {
            security::check_action_security(action, &mut diags);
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

            // Track linear resource params (Rule 3) and CEI ordering (Rule 2)
            let mut param_decimals: HashMap<String, u8> = field_decimals.clone();
            let mut mut_params: HashSet<String> = HashSet::new();
            let mut immut_params: HashSet<String> = HashSet::new();
            let mut destroyed: HashSet<String> = HashSet::new();
            let mut saw_interaction = false;
            let mut effects = Vec::new();

            let mut zir_params = Vec::new();
            let mut dict_env = DictEnv {
                fields: &dict_fields,
                fallback_fields: &dict_types,
                locals: HashMap::new(),
                record_vars: HashMap::new(),
                scalar_locals: HashMap::new(),
            };
            for p in &action.params {
                validate_dict_type(&p.ty, &mut diags);
                if is_dict_type(&p.ty) && p.ty.args.len() == 2 {
                    dict_env.locals.insert(p.name.clone(), (p.ty.args[0].clone(), p.ty.args[1].clone()));
                } else {
                    dict_env.record_vars.insert(p.name.clone(), p.ty.name.clone());
                    dict_env.scalar_locals.insert(p.name.clone(), p.ty.name.clone());
                }
                if p.is_mut {
                    mut_params.insert(p.name.clone());
                } else {
                    immut_params.insert(p.name.clone());
                }
                if let Some(d) = p.ty.decimals {
                    param_decimals.insert(p.name.clone(), d);
                }
                zir_params.push(ZirParam {
                    name: p.name.clone(),
                    ty: p.ty.name.clone(),
                    is_mut: p.is_mut,
                    is_resource: resource_names.contains(&p.ty.name),
                });
            }

            for req in &action.requires {
                check_expr_dict_indexes(&req.condition, &dict_env, &mut diags);
            }

            for stmt in &action.body {
                match stmt {
                    Stmt::Let { name, value, .. } => {
                        check_dict_expr(value, None, &mut diags);
                        check_expr_dict_indexes(value, &dict_env, &mut diags);
                        if let Some(ty_expr) = infer_dict_type_expr(value, &dict_env) {
                            if is_dict_type(&ty_expr) && ty_expr.args.len() == 2 {
                                dict_env.locals.insert(name.clone(), (ty_expr.args[0].clone(), ty_expr.args[1].clone()));
                            }
                        } else if let Some(st) = infer_expr_type_env(value, &dict_env) {
                            dict_env.scalar_locals.insert(name.clone(), st.to_string());
                        }
                    }
                    Stmt::Assign { target, value, span } => {
                        if let Expr::FieldAccess { base, .. } = target {
                            if let Expr::Ident(bname, _) = base.as_ref() {
                                if immut_params.contains(bname) && !mut_params.contains(bname) {
                                    diags.push(Diagnostic {
                                        severity: Severity::Error,
                                        code: "E0205",
                                        message: format!(
                                            "cannot mutate parameter '{}' in action '{}' without `mut`",
                                            bname, action.name
                                        ),
                                        span: *span,
                                    });
                                }
                            }
                        }
                        check_expr_dict_indexes(value, &dict_env, &mut diags);
                        if let Expr::Index { base, index, .. } = target {
                            if let Some((_, vt)) = check_dict_index(base, index, &dict_env, &mut diags) {
                                if let Some(val_ty) = infer_expr_type_env(value, &dict_env) {
                                    if !types_compatible(&vt.name, &val_ty) {
                                        diags.push(Diagnostic {
                                            severity: Severity::Error,
                                            code: "E0215",
                                            message: format!(
                                                "dictionary value type mismatch in action '{}': expected '{}', found '{}'",
                                                action.name, vt.name, val_ty
                                            ),
                                            span: value.span(),
                                        });
                                    }
                                }
                            }
                        } else if let Some((kt, vt)) = lookup_dict_type(target, &dict_env) {
                            check_dict_expr(value, Some((&kt, &vt)), &mut diags);
                        } else {
                            check_dict_expr(value, None, &mut diags);
                        }
                        if saw_interaction {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E0202",
                                message: format!(
                                    "CEI/reentrancy violation in action '{}': state mutation after external interaction",
                                    action.name
                                ),
                                span: *span,
                            });
                        }
                        if let (Some(td), Some(vd)) = (expr_decimals(target, &param_decimals), expr_decimals(value, &param_decimals)) {
                            if td != vd {
                                diags.push(Diagnostic {
                                    severity: Severity::Error,
                                    code: "E0204",
                                    message: format!(
                                        "unit mismatch in action '{}': cannot assign Amount(decimals: {}) to Amount(decimals: {})",
                                        action.name, vd, td
                                    ),
                                    span: *span,
                                });
                            }
                        }
                        effects.push(ZirInstr::Assign { target: fmt_expr(target), expr: fmt_expr(value) });
                    }
                    Stmt::Transfer { amount, from, to, .. } => {
                        saw_interaction = true;
                        effects.push(ZirInstr::Transfer {
                            amount: fmt_expr(amount),
                            from: fmt_expr(from),
                            to: fmt_expr(to),
                        });
                    }
                    Stmt::Mint { amount, to, span } => {
                        if saw_interaction {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E0202",
                                message: format!("CEI violation in '{}': mint after external interaction", action.name),
                                span: *span,
                            });
                        }
                        effects.push(ZirInstr::Mint { amount: fmt_expr(amount), to: fmt_expr(to) });
                    }
                    Stmt::Burn { amount, from, span } => {
                        if saw_interaction {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E0202",
                                message: format!("CEI violation in '{}': burn after external interaction", action.name),
                                span: *span,
                            });
                        }
                        effects.push(ZirInstr::Burn { amount: fmt_expr(amount), from: fmt_expr(from) });
                    }
                    Stmt::Create { type_name, .. } => {
                        effects.push(ZirInstr::Create { type_name: type_name.clone() });
                    }
                    Stmt::Destroy { target, span } => {
                        let name = fmt_expr(target);
                        if !destroyed.insert(name.clone()) {
                            diags.push(Diagnostic {
                                severity: Severity::Error,
                                code: "E0203",
                                message: format!("linear resource '{}' destroyed more than once", name),
                                span: *span,
                            });
                        }
                        effects.push(ZirInstr::Destroy { target: name });
                    }
                    Stmt::Call { target, .. } => {
                        saw_interaction = true;
                        effects.push(ZirInstr::ExternalCall { target: target.clone() });
                    }
                    Stmt::Fail { reason, .. } => {
                        effects.push(ZirInstr::Fail { reason: fmt_expr(reason) });
                    }
                    Stmt::Return { value, .. } => {
                        effects.push(ZirInstr::Return { value: value.as_ref().map(fmt_expr) });
                    }
                    _ => {}
                }
            }

            actions.push(ZirAction {
                name: action.name.clone(),
                auth,
                params: zir_params,
                requires: action.requires.iter().map(|r| fmt_expr(&r.condition)).collect(),
                effects,
                emits: action.emits.iter().map(|e| e.event_name.clone()).collect(),
            });
        } else if let ContractItem::View(view) = item {
            let mut view_dict_env = DictEnv {
                fields: &dict_fields,
                fallback_fields: &dict_types,
                locals: HashMap::new(),
                record_vars: HashMap::new(),
                scalar_locals: HashMap::new(),
            };
            for p in &view.params {
                validate_dict_type(&p.ty, &mut diags);
                if is_dict_type(&p.ty) && p.ty.args.len() == 2 {
                    view_dict_env.locals.insert(p.name.clone(), (p.ty.args[0].clone(), p.ty.args[1].clone()));
                } else {
                    view_dict_env.record_vars.insert(p.name.clone(), p.ty.name.clone());
                    view_dict_env.scalar_locals.insert(p.name.clone(), p.ty.name.clone());
                }
            }
            for stmt in &view.body {
                match stmt {
                    Stmt::Assign { span, .. }
                    | Stmt::Transfer { span, .. }
                    | Stmt::Mint { span, .. }
                    | Stmt::Burn { span, .. }
                    | Stmt::Create { span, .. }
                    | Stmt::Destroy { span, .. }
                    | Stmt::Call { span, .. } => {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            code: "E0206",
                            message: format!(
                                "view '{}' must be pure and cannot mutate state or call externally",
                                view.name
                            ),
                            span: *span,
                        });
                    }
                    Stmt::Let { name, value, .. } => {
                        check_dict_expr(value, None, &mut diags);
                        check_expr_dict_indexes(value, &view_dict_env, &mut diags);
                        if let Some(ty_expr) = infer_dict_type_expr(value, &view_dict_env) {
                            if is_dict_type(&ty_expr) && ty_expr.args.len() == 2 {
                                view_dict_env.locals.insert(name.clone(), (ty_expr.args[0].clone(), ty_expr.args[1].clone()));
                            }
                        } else if let Some(st) = infer_expr_type_env(value, &view_dict_env) {
                            view_dict_env.scalar_locals.insert(name.clone(), st.to_string());
                        }
                    }
                    Stmt::Return { value: Some(v), .. } => {
                        check_dict_expr(v, None, &mut diags);
                        check_expr_dict_indexes(v, &view_dict_env, &mut diags);
                    }
                    _ => {}
                }
            }
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    Ok(ZirModule {
        name: contract.name.clone(),
        version: contract.version.unwrap_or(1),
        entities,
        resources,
        events,
        invariants,
        actions,
    })
}

fn expr_decimals(expr: &Expr, table: &HashMap<String, u8>) -> Option<u8> {
    match expr {
        Expr::Ident(n, _) => table.get(n).copied(),
        Expr::FieldAccess { field, .. } => table.get(field).copied(),
        _ => None,
    }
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
        Expr::Int(_, _) => Some("u256"),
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

struct DictEnv<'a> {
    fields: &'a HashMap<(String, String), (TypeExpr, TypeExpr)>,
    fallback_fields: &'a HashMap<String, (TypeExpr, TypeExpr)>,
    locals: HashMap<String, (TypeExpr, TypeExpr)>,
    record_vars: HashMap<String, String>,
    scalar_locals: HashMap<String, String>,
}

fn infer_expr_type_env(expr: &Expr, env: &DictEnv<'_>) -> Option<String> {
    match expr {
        Expr::Ident(name, _) => {
            if env.locals.contains_key(name) {
                Some("Map".to_string())
            } else {
                env.scalar_locals.get(name).cloned()
            }
        }
        _ => infer_expr_type(expr).map(|s| s.to_string()),
    }
}

fn infer_dict_type_expr(expr: &Expr, env: &DictEnv<'_>) -> Option<TypeExpr> {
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

fn lookup_dict_type(expr: &Expr, env: &DictEnv<'_>) -> Option<(TypeExpr, TypeExpr)> {
    match expr {
        Expr::Ident(name, _) => env.locals.get(name).cloned(),
        Expr::FieldAccess { base, field, .. } => {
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
    env: &DictEnv<'_>,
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

fn check_expr_dict_indexes(expr: &Expr, env: &DictEnv<'_>, diags: &mut Vec<Diagnostic>) {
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
    let mut existing_enums = HashSet::new();
    let mut existing_entities = HashSet::new();
    let mut existing_resources = HashSet::new();
    let mut existing_structs = HashSet::new();
    let mut existing_events = HashSet::new();
    let mut existing_errors = HashSet::new();
    let mut existing_helpers = HashSet::new();

    for item in &target.items {
        match item {
            ContractItem::Const(c) => { existing_consts.insert(c.name.clone()); }
            ContractItem::Role(r) => { existing_roles.insert(r.name.clone()); }
            ContractItem::Enum(e) => { existing_enums.insert(e.name.clone()); }
            ContractItem::Entity(e) => { existing_entities.insert(e.name.clone()); }
            ContractItem::Resource(r) => { existing_resources.insert(r.name.clone()); }
            ContractItem::Struct(s) => { existing_structs.insert(s.name.clone()); }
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
                ContractItem::Enum(e) if existing_enums.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Entity(e) if existing_entities.insert(e.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Resource(r) if existing_resources.insert(r.name.clone()) => {
                    to_prepend.push(item.clone());
                }
                ContractItem::Struct(s) if existing_structs.insert(s.name.clone()) => {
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

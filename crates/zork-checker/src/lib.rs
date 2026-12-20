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

    for item in &contract.items {
        match item {
            ContractItem::Entity(e) => {
                entity_names.insert(e.name.clone());
                let mut fields = Vec::new();
                for f in &e.fields {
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
            ContractItem::Event(ev) => {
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
            for p in &action.params {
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

            for stmt in &action.body {
                match stmt {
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
    }
}

//! Dedicated compile-time Web3 exploit & vulnerability prevention pass.
//!
//! Targets common high-severity Solidity & Solana bugs:
//! - E0207: Division or modulo by zero literal
//! - E0208: Self-transfer double-spend hazard (`transfer x from a to a`)
//! - E0209: Unprotected `mint` / `burn` / `destroy` on an action with `by anyone`
//! - E0210: Zero-amount / negative-value check warning note for transfers (future lint)

use zork_diagnostics::{Diagnostic, Severity};
use zork_syntax::ast::*;

use crate::fmt_expr;

pub fn check_action_security(action: &ActionDecl, diags: &mut Vec<Diagnostic>) {
    let is_public_anyone = matches!(action.by, Some(AuthClause::Anyone));
    for req in &action.requires {
        check_expr_div_zero(&req.condition, &action.name, diags);
        if let Some(err) = &req.error {
            check_expr_div_zero(err, &action.name, diags);
        }
    }
    if let Some(auto) = &action.automated {
        check_expr_div_zero(&auto.interval, &action.name, diags);
        if let Some(cond) = &auto.condition {
            check_expr_div_zero(cond, &action.name, diags);
        }
    }
    for ens in &action.ensures {
        check_expr_div_zero(ens, &action.name, diags);
    }
    for em in &action.emits {
        for arg in &em.args {
            check_expr_div_zero(arg, &action.name, diags);
        }
    }
    check_stmts_security(&action.body, &action.name, is_public_anyone, diags);
}

pub fn check_init_security(init: &InitDecl, diags: &mut Vec<Diagnostic>) {
    for req in &init.requires {
        check_expr_div_zero(&req.condition, "init", diags);
        if let Some(err) = &req.error {
            check_expr_div_zero(err, "init", diags);
        }
    }
    check_stmts_security(&init.body, "init", false, diags);
}

pub fn check_view_security(view: &ViewDecl, diags: &mut Vec<Diagnostic>) {
    check_stmts_security(&view.body, &view.name, false, diags);
}

pub fn check_helper_security(helper: &HelperDecl, diags: &mut Vec<Diagnostic>) {
    check_stmts_security(&helper.body, &helper.name, false, diags);
}

pub fn check_expr_security(expr: &Expr, context_name: &str, diags: &mut Vec<Diagnostic>) {
    check_expr_div_zero(expr, context_name, diags);
}

fn check_stmts_security(
    stmts: &[Stmt],
    fn_name: &str,
    is_public_anyone: bool,
    diags: &mut Vec<Diagnostic>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Transfer { amount, from, to, span } => {
                check_expr_div_zero(amount, fn_name, diags);
                check_expr_div_zero(from, fn_name, diags);
                check_expr_div_zero(to, fn_name, diags);
                if fmt_expr(from) == fmt_expr(to) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0208",
                        message: format!(
                            "self-transfer / double-spend hazard in action '{}': source and destination '{}' are identical",
                            fn_name,
                            fmt_expr(from)
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::Mint { amount, to, span } => {
                check_expr_div_zero(amount, fn_name, diags);
                check_expr_div_zero(to, fn_name, diags);
                if is_public_anyone {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0209",
                        message: format!(
                            "privilege escalation in action '{}': `mint` cannot be allowed under `by anyone`",
                            fn_name
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::Burn { amount, from, span } => {
                check_expr_div_zero(amount, fn_name, diags);
                check_expr_div_zero(from, fn_name, diags);
                if is_public_anyone {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0209",
                        message: format!(
                            "privilege escalation in action '{}': `burn` cannot be allowed under `by anyone`",
                            fn_name
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::Destroy { target, span } => {
                check_expr_div_zero(target, fn_name, diags);
                if is_public_anyone {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0209",
                        message: format!(
                            "privilege escalation in action '{}': `destroy` cannot be allowed under `by anyone`",
                            fn_name
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::Assign { target, value, .. } => {
                check_expr_div_zero(target, fn_name, diags);
                check_expr_div_zero(value, fn_name, diags);
            }
            Stmt::Let { value, .. } => {
                check_expr_div_zero(value, fn_name, diags);
            }
            Stmt::Return { value: Some(value), .. } => {
                check_expr_div_zero(value, fn_name, diags);
            }
            Stmt::Return { value: None, .. } => {}
            Stmt::Create { fields, .. } => {
                for (_, val) in fields {
                    check_expr_div_zero(val, fn_name, diags);
                }
            }
            Stmt::Call { args, .. } => {
                for arg in args {
                    check_expr_div_zero(arg, fn_name, diags);
                }
            }
            Stmt::Fail { reason, .. } => {
                check_expr_div_zero(reason, fn_name, diags);
            }
            Stmt::Expr { expr, .. } => {
                check_expr_div_zero(expr, fn_name, diags);
            }
            Stmt::If { cond, then_body, else_body, .. } => {
                check_expr_div_zero(cond, fn_name, diags);
                check_stmts_security(then_body, fn_name, is_public_anyone, diags);
                check_stmts_security(else_body, fn_name, is_public_anyone, diags);
            }
            Stmt::For { iter, body, .. } => {
                check_expr_div_zero(iter, fn_name, diags);
                check_stmts_security(body, fn_name, is_public_anyone, diags);
            }
        }
    }
}

fn is_zero_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Int(v, _) => v == "0" || v.parse::<u128>().ok() == Some(0),
        Expr::Hex(v, _) => {
            let trimmed = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(v);
            !trimmed.is_empty() && trimmed.chars().all(|c| c == '0')
        }
        _ => false,
    }
}

fn check_expr_div_zero(expr: &Expr, action_name: &str, diags: &mut Vec<Diagnostic>) {
    match expr {
        Expr::Binary { op: BinOp::Div | BinOp::Rem, left, right, span } => {
            if is_zero_literal(right) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0207",
                    message: format!(
                        "division or modulo by zero in action '{}'",
                        action_name
                    ),
                    span: *span,
                });
            }
            check_expr_div_zero(left, action_name, diags);
            check_expr_div_zero(right, action_name, diags);
        }
        Expr::Binary { left, right, .. } => {
            check_expr_div_zero(left, action_name, diags);
            check_expr_div_zero(right, action_name, diags);
        }
        Expr::Not(inner, _) | Expr::Old(inner, _) => check_expr_div_zero(inner, action_name, diags),
        Expr::FieldAccess { base, .. } => check_expr_div_zero(base, action_name, diags),
        Expr::Call { args, .. } => {
            for arg in args {
                check_expr_div_zero(arg, action_name, diags);
            }
        }
        Expr::DictLiteral { entries, .. } => {
            for (k, v) in entries {
                check_expr_div_zero(k, action_name, diags);
                check_expr_div_zero(v, action_name, diags);
            }
        }
        Expr::Index { base, index, .. } => {
            check_expr_div_zero(base, action_name, diags);
            check_expr_div_zero(index, action_name, diags);
        }
        _ => {}
    }
}

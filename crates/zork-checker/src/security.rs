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

    for stmt in &action.body {
        match stmt {
            Stmt::Transfer { from, to, span, .. } => {
                if fmt_expr(from) == fmt_expr(to) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        code: "E0208",
                        message: format!(
                            "self-transfer / double-spend hazard in action '{}': source and destination '{}' are identical",
                            action.name,
                            fmt_expr(from)
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::Mint { span, .. } if is_public_anyone => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0209",
                    message: format!(
                        "privilege escalation in action '{}': `mint` cannot be allowed under `by anyone`",
                        action.name
                    ),
                    span: *span,
                });
            }
            Stmt::Burn { span, .. } if is_public_anyone => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0209",
                    message: format!(
                        "privilege escalation in action '{}': `burn` cannot be allowed under `by anyone`",
                        action.name
                    ),
                    span: *span,
                });
            }
            Stmt::Destroy { span, .. } if is_public_anyone => {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    code: "E0209",
                    message: format!(
                        "privilege escalation in action '{}': `destroy` cannot be allowed under `by anyone`",
                        action.name
                    ),
                    span: *span,
                });
            }
            Stmt::Assign { value, .. } | Stmt::Let { value, .. } => {
                check_expr_div_zero(value, &action.name, diags);
            }
            Stmt::Return { value: Some(value), .. } => {
                check_expr_div_zero(value, &action.name, diags);
            }
            _ => {}
        }
    }
}

fn check_expr_div_zero(expr: &Expr, action_name: &str, diags: &mut Vec<Diagnostic>) {
    match expr {
        Expr::Binary { op: BinOp::Div | BinOp::Rem, left, right, span } => {
            if matches!(right.as_ref(), Expr::Int(v, _) if v == "0") {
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

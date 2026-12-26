//! Dedicated compile-time Web3 exploit & vulnerability prevention pass.
//!
//! Targets common high-severity Solidity & Solana bugs:
//! - E0207: Division or modulo by zero literal
//! - E0208: Self-transfer double-spend hazard (`transfer x from a to a`)
//! - E0209: Unprotected `mint` / `burn` / `destroy` on an action with `by anyone`
//! - E0210: Opt-in warning for unguarded zero-amount transfers (`--warn-zero-transfer`)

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

pub fn check_contract_zero_transfer_warnings(contract: &Contract, diags: &mut Vec<Diagnostic>) {
    for item in &contract.items {
        if let ContractItem::Action(action) = item {
            check_action_zero_transfer(action, diags);
        }
    }
}

fn check_action_zero_transfer(action: &ActionDecl, diags: &mut Vec<Diagnostic>) {
    let mut guarded = Vec::new();
    for req in &action.requires {
        collect_nonzero_guards(&req.condition, &mut guarded);
    }

    check_stmts_zero_transfer(&action.body, &action.name, &guarded, diags);

    // Also flag ERC-20-style `transfer` / `transferFrom` actions that mutate balances
    // directly without `Stmt::Transfer` when their amount parameter lacks a non-zero guard.
    if !contains_transfer_stmt(&action.body)
        && matches!(
            action.name.as_str(),
            "transfer" | "transferFrom" | "transfer_from"
        )
    {
        if let Some(amt_param) = find_transfer_amount_param(&action.params) {
            if !guarded.iter().any(|g| g == &amt_param.name) {
                diags.push(Diagnostic {
                    severity: Severity::Warning,
                    code: "E0210",
                    message: format!(
                        "action '{}' allows zero-value transfer of '{}' without a non-zero guard (e.g. `requires {} > 0`)",
                        action.name, amt_param.name, amt_param.name
                    ),
                    span: action.span,
                });
            }
        }
    }
}

fn contains_transfer_stmt(stmts: &[Stmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        Stmt::Transfer { .. } => true,
        Stmt::If {
            then_body,
            else_body,
            ..
        } => contains_transfer_stmt(then_body) || contains_transfer_stmt(else_body),
        Stmt::For { body, .. } => contains_transfer_stmt(body),
        _ => false,
    })
}

fn find_transfer_amount_param(params: &[Param]) -> Option<&Param> {
    let is_numeric_ty = |ty: &TypeExpr| {
        matches!(
            ty.name.as_str(),
            "Amount" | "u8" | "u16" | "u32" | "u64" | "u128" | "u256" | "i8" | "i16" | "i32" | "i64" | "i128" | "i256"
        )
    };
    params
        .iter()
        .find(|p| {
            matches!(p.name.as_str(), "amount" | "value" | "amt") && is_numeric_ty(&p.ty)
        })
}

fn is_one_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Int(v, _) => {
            let (digits, _) = zork_ir::mir::split_int_suffix(v);
            digits == "1" || digits.parse::<u128>().ok() == Some(1)
        }
        Expr::Hex(v, _) => {
            let (body, _) = zork_ir::mir::split_int_suffix(v);
            let trimmed = body
                .strip_prefix("0x")
                .or_else(|| body.strip_prefix("0X"))
                .unwrap_or(body);
            u128::from_str_radix(trimmed, 16).ok() == Some(1)
        }
        _ => false,
    }
}

fn is_positive_literal(expr: &Expr) -> bool {
    match expr {
        Expr::Int(v, _) => {
            let (digits, _) = zork_ir::mir::split_int_suffix(v);
            digits.parse::<u128>().ok().is_some_and(|n| n > 0)
        }
        Expr::Hex(v, _) => {
            let (body, _) = zork_ir::mir::split_int_suffix(v);
            let trimmed = body
                .strip_prefix("0x")
                .or_else(|| body.strip_prefix("0X"))
                .unwrap_or(body);
            u128::from_str_radix(trimmed, 16).ok().is_some_and(|n| n > 0)
        }
        _ => false,
    }
}

fn collect_nonzero_guards(expr: &Expr, guarded: &mut Vec<String>) {
    match expr {
        Expr::Binary {
            op: BinOp::And,
            left,
            right,
            ..
        } => {
            collect_nonzero_guards(left, guarded);
            collect_nonzero_guards(right, guarded);
        }
        Expr::Binary {
            op: BinOp::Gt,
            left,
            right,
            ..
        } if is_zero_literal(right) => {
            guarded.push(fmt_expr(left));
        }
        Expr::Binary {
            op: BinOp::NotEq,
            left,
            right,
            ..
        } => {
            if is_zero_literal(right) {
                guarded.push(fmt_expr(left));
            } else if is_zero_literal(left) {
                guarded.push(fmt_expr(right));
            }
        }
        Expr::Binary {
            op: BinOp::Lt,
            left,
            right,
            ..
        } if is_zero_literal(left) => {
            guarded.push(fmt_expr(right));
        }
        Expr::Binary {
            op: BinOp::GtEq,
            left,
            right,
            ..
        } if is_one_literal(right) => {
            guarded.push(fmt_expr(left));
        }
        Expr::Binary {
            op: BinOp::LtEq,
            left,
            right,
            ..
        } if is_one_literal(left) => {
            guarded.push(fmt_expr(right));
        }
        Expr::Not(inner, _) => {
            if let Expr::Binary {
                op: BinOp::Eq,
                left,
                right,
                ..
            } = inner.as_ref()
            {
                if is_zero_literal(right) {
                    guarded.push(fmt_expr(left));
                } else if is_zero_literal(left) {
                    guarded.push(fmt_expr(right));
                }
            }
        }
        _ => {}
    }
}

fn check_stmts_zero_transfer(
    stmts: &[Stmt],
    action_name: &str,
    guarded: &[String],
    diags: &mut Vec<Diagnostic>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Transfer { amount, span, .. } => {
                if is_positive_literal(amount) {
                    continue;
                }
                let amt_str = fmt_expr(amount);
                if is_zero_literal(amount) || !guarded.iter().any(|g| g == &amt_str) {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        code: "E0210",
                        message: format!(
                            "action '{}' performs a transfer of '{}' without a non-zero guard (e.g. `requires {} > 0`)",
                            action_name, amt_str, amt_str
                        ),
                        span: *span,
                    });
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let mut then_guarded = guarded.to_vec();
                collect_nonzero_guards(cond, &mut then_guarded);
                check_stmts_zero_transfer(then_body, action_name, &then_guarded, diags);
                check_stmts_zero_transfer(else_body, action_name, guarded, diags);
            }
            Stmt::For { body, .. } => {
                check_stmts_zero_transfer(body, action_name, guarded, diags);
            }
            _ => {}
        }
    }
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
        Expr::Int(v, _) => {
            let (digits, _) = zork_ir::mir::split_int_suffix(v);
            digits == "0" || digits.parse::<u128>().ok() == Some(0)
        }
        Expr::Hex(v, _) => {
            let (body, _) = zork_ir::mir::split_int_suffix(v);
            let trimmed = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")).unwrap_or(body);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check_program, check_zero_transfer_warnings};
    use zork_syntax::parse_source;

    fn warnings_for(src: &str) -> Vec<Diagnostic> {
        let prog = parse_source(src).expect("valid zork source");
        // Must remain valid by default (silent, no E0210 error)
        check_program(&prog).expect("check_program should pass without E0210");
        check_zero_transfer_warnings(&prog)
    }

    #[test]
    fn stmt_transfer_warns_only_when_unguarded_and_enabled() {
        let unguarded = r#"
contract Vault
  resource Bal
    owner: Address
    amount: u128

  action send(a: mut Bal, b: mut Bal, amt: u128)
    by caller
    does
      transfer amt from a to b
"#;
        let w = warnings_for(unguarded);
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].severity, Severity::Warning);
        assert_eq!(w[0].code, "E0210");

        for guard in [
            "amt > 0",
            "0 < amt",
            "amt != 0",
            "0 != amt",
            "amt >= 1",
            "1 <= amt",
            "not (amt == 0)",
            "a.amount >= amt and amt > 0",
        ] {
            let guarded = format!(
                r#"
contract Vault
  resource Bal
    owner: Address
    amount: u128

  action send(a: mut Bal, b: mut Bal, amt: u128)
    by caller
    requires {guard}
    does
      transfer amt from a to b
"#
            );
            let gw = warnings_for(&guarded);
            assert!(
                gw.is_empty(),
                "expected no E0210 for guard `{guard}`, got: {gw:?}"
            );
        }

        // `0 > amt` is not a valid non-zero guard
        let bogus_guard = r#"
contract Vault
  resource Bal
    owner: Address
    amount: u128

  action send(a: mut Bal, b: mut Bal, amt: u128)
    by caller
    requires 0 > amt
    does
      transfer amt from a to b
"#;
        assert_eq!(warnings_for(bogus_guard).len(), 1);
    }

    #[test]
    fn stmt_transfer_handles_literals_and_if_guard() {
        let src = r#"
contract Vault
  resource Bal
    owner: Address
    amount: u128

  action lit_zero(a: mut Bal, b: mut Bal)
    by caller
    does
      transfer 0 from a to b

  action lit_pos(a: mut Bal, b: mut Bal)
    by caller
    does
      transfer 5 from a to b

  action if_guarded(a: mut Bal, b: mut Bal, amt: u128)
    by caller
    does
      if amt > 0
        transfer amt from a to b
"#;
        let w = warnings_for(src);
        assert_eq!(w.len(), 1, "expected only lit_zero to warn, got: {w:?}");
        assert!(w[0].message.contains("lit_zero"));
    }

    #[test]
    fn erc20_standard_and_prod_vault_behavior() {
        let erc20 = include_str!("../../../examples/token_suite/modules/erc20_standard.zork");
        let w = warnings_for(erc20);
        assert_eq!(w.len(), 2, "expected warnings for transfer and transferFrom, got: {w:?}");
        assert!(w.iter().all(|d| d.code == "E0210" && d.severity == Severity::Warning));
        assert!(w.iter().any(|d| d.message.contains("'transfer'")));
        assert!(w.iter().any(|d| d.message.contains("'transferFrom'")));

        let vault = include_str!("../../../examples/production/prod_vault.zork");
        let vw = warnings_for(vault);
        assert!(vw.is_empty(), "expected zero E0210 warnings on prod_vault.zork, got: {vw:?}");
    }

    #[test]
    fn named_transfer_with_guarded_or_positive_stmt_transfer_does_not_false_positive() {
        let src = r#"
contract SafeTransfer
  resource Bal
    owner: Address
    amount: u128

  action transfer(a: mut Bal, b: mut Bal, amount: u128)
    by caller
    does
      if amount > 0
        transfer amount from a to b

  action transferFrom(a: mut Bal, b: mut Bal, amount: u128)
    by caller
    does
      transfer 1 from a to b
"#;
        let w = warnings_for(src);
        assert!(
            w.is_empty(),
            "expected no false positive E0210 when Stmt::Transfer is present and safe, got: {w:?}"
        );
    }
}

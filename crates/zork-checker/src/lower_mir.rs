//! Lowers checked Zork AST contracts into typed Control-Flow `MirModule`.

use zork_ir::mir::*;
use zork_syntax::ast::*;

pub fn lower_contract_to_mir(contract: &Contract) -> MirModule {
    let mut functions = Vec::new();
    for item in &contract.items {
        if let ContractItem::Action(action) = item {
            let params = action
                .params
                .iter()
                .map(|p| (p.name.clone(), lower_type(&p.ty), p.is_mut))
                .collect();

            let auth_check = action.by.as_ref().map(|b| match b {
                AuthClause::Caller => MirValue::Caller,
                AuthClause::Owner => MirValue::Owner,
                AuthClause::Anyone => MirValue::Bool(true),
                AuthClause::Expr(e) => lower_value(e),
            });

            let mut stmts = Vec::new();
            for req in &action.requires {
                stmts.push(MirStmt::Require {
                    cond: lower_value(&req.condition),
                    reason: None,
                });
            }
            for s in &action.body {
                if let Some(ms) = lower_stmt(s) {
                    stmts.push(ms);
                }
            }
            for em in &action.emits {
                stmts.push(MirStmt::Emit {
                    event_name: em.event_name.clone(),
                    args: em.args.iter().map(lower_value).collect(),
                });
            }

            functions.push(MirFunction {
                name: action.name.clone(),
                is_action: true,
                automated: action.automated.is_some(),
                auth_check,
                params,
                ret_ty: action.ret_ty.as_ref().map(lower_type).unwrap_or(MirType::Unit),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts,
                    terminator: MirTerminator::Return(None),
                }],
            });
        }
    }

    MirModule {
        name: contract.name.clone(),
        version: contract.version.unwrap_or(1),
        functions,
    }
}

fn lower_type(ty: &TypeExpr) -> MirType {
    match ty.name.as_str() {
        "Bool" => MirType::Bool,
        "Address" => MirType::Address,
        "String" => MirType::String,
        "Bytes" => MirType::Bytes,
        "u8" => MirType::Uint(8),
        "u16" => MirType::Uint(16),
        "u32" => MirType::Uint(32),
        "u64" => MirType::Uint(64),
        "u128" => MirType::Uint(128),
        "u256" => MirType::Uint(256),
        "i8" => MirType::Int(8),
        "i16" => MirType::Int(16),
        "i32" => MirType::Int(32),
        "i64" => MirType::Int(64),
        "i128" => MirType::Int(128),
        "i256" => MirType::Int(256),
        "Amount" => MirType::Amount {
            bits: 128,
            decimals: ty.decimals.unwrap_or(0),
        },
        other => MirType::Record(other.to_string()),
    }
}

fn lower_stmt(stmt: &Stmt) -> Option<MirStmt> {
    match stmt {
        Stmt::Assign { target, value, .. } => Some(MirStmt::Assign {
            target: lower_value(target),
            value: lower_value(value),
        }),
        Stmt::Transfer { amount, from, to, .. } => Some(MirStmt::Transfer {
            amount: lower_value(amount),
            from: lower_value(from),
            to: lower_value(to),
        }),
        Stmt::Mint { amount, to, .. } => Some(MirStmt::Mint {
            amount: lower_value(amount),
            to: lower_value(to),
        }),
        Stmt::Burn { amount, from, .. } => Some(MirStmt::Burn {
            amount: lower_value(amount),
            from: lower_value(from),
        }),
        Stmt::Create { type_name, .. } => Some(MirStmt::Create {
            type_name: type_name.clone(),
        }),
        Stmt::Destroy { target, .. } => Some(MirStmt::Destroy {
            target: lower_value(target),
        }),
        Stmt::Call { target, args, .. } => Some(MirStmt::ExternalCall {
            target: target.clone(),
            args: args.iter().map(lower_value).collect(),
        }),
        _ => None,
    }
}

fn lower_value(expr: &Expr) -> MirValue {
    match expr {
        Expr::Ident(n, _) => MirValue::Local(n.clone()),
        Expr::Caller(_) => MirValue::Caller,
        Expr::Owner(_) => MirValue::Owner,
        Expr::Bool(b, _) => MirValue::Bool(*b),
        Expr::Int(v, _) | Expr::Decimal(v, _) | Expr::Hex(v, _) => MirValue::Int(v.clone()),
        Expr::Str(s, _) => MirValue::Str(s.clone()),
        Expr::FieldAccess { base, field, .. } => {
            let base_name = match base.as_ref() {
                Expr::Ident(n, _) => n.clone(),
                _ => "expr".to_string(),
            };
            MirValue::Field {
                base: base_name,
                field: field.clone(),
            }
        }
        _ => MirValue::Local("expr".to_string()),
    }
}

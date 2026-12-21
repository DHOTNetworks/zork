//! Lowers checked Zork AST contracts into typed Control-Flow `MirModule`.

use std::collections::{HashMap, HashSet};

use zork_ir::mir::*;
use zork_syntax::ast::*;

pub fn lower_contract_to_mir(contract: &Contract) -> MirModule {
    let mut entity_map: HashMap<String, &EntityDecl> = HashMap::new();
    let mut entity_order: Vec<&EntityDecl> = Vec::new();
    let mut res_balance_fields: HashMap<String, String> = HashMap::new();
    let mut used_entity_types: HashSet<String> = HashSet::new();
    for item in &contract.items {
        match item {
            ContractItem::Resource(r) => {
                if let Some(bf) = pick_balance_field(&r.fields) {
                    res_balance_fields.insert(r.name.clone(), bf);
                }
            }
            ContractItem::Entity(e) => {
                if let Some(bf) = pick_balance_field(&e.fields) {
                    res_balance_fields.insert(e.name.clone(), bf);
                }
                entity_map.insert(e.name.clone(), e);
                entity_order.push(e);
            }
            ContractItem::Init(init) => {
                for p in &init.params {
                    used_entity_types.insert(p.ty.name.clone());
                }
            }
            ContractItem::Action(action) => {
                for p in &action.params {
                    used_entity_types.insert(p.ty.name.clone());
                }
            }
            ContractItem::View(view) => {
                for p in &view.params {
                    used_entity_types.insert(p.ty.name.clone());
                }
            }
            _ => {}
        }
    }

    let mut events = Vec::new();
    let mut init_fn = None;
    let mut functions = Vec::new();
    for item in &contract.items {
        if let ContractItem::Event(ev) = item {
            events.push(MirEvent {
                name: ev.name.clone(),
                params: ev
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), lower_type(&p.ty)))
                    .collect(),
                indexed: ev.indexed.clone(),
            });
        } else if let ContractItem::Init(init) = item {
            let params: Vec<(String, MirType, bool)> = init
                .params
                .iter()
                .map(|p| (p.name.clone(), lower_type(&p.ty), p.is_mut))
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");
            let mut stmts = Vec::new();
            for req in &init.requires {
                stmts.push(MirStmt::Require {
                    cond: lower_value_scoped(&req.condition, has_owner_param),
                    reason: None,
                });
            }
            // Lower entity field defaults for init params first, then remaining entities
            // with defaults (keyed by entity type name -> canonical bytes32(0) slot).
            let mut initialized_entities: HashSet<String> = HashSet::new();
            for p in &init.params {
                if let Some(ent) = entity_map.get(&p.ty.name) {
                    initialized_entities.insert(ent.name.clone());
                    for f in &ent.fields {
                        if let Some(def) = &f.default {
                            push_assign_stmts(
                                &mut stmts,
                                MirValue::Field { base: p.name.clone(), field: f.name.clone() },
                                lower_value_scoped(def, has_owner_param),
                            );
                        }
                    }
                }
            }
            for ent in &entity_order {
                if initialized_entities.contains(&ent.name) || !used_entity_types.contains(&ent.name) {
                    continue;
                }
                for f in &ent.fields {
                    if let Some(def) = &f.default {
                        push_assign_stmts(
                            &mut stmts,
                            MirValue::Field { base: ent.name.clone(), field: f.name.clone() },
                            lower_value_scoped(def, false),
                        );
                    }
                }
            }
            let param_types: HashMap<String, String> = init
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.name.clone()))
                .collect();
            for s in &init.body {
                lower_stmt_into(s, has_owner_param, &param_types, &res_balance_fields, &mut stmts);
            }
            init_fn = Some(MirFunction {
                name: "init".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params,
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts,
                    terminator: MirTerminator::Return(None),
                }],
            });
        } else if let ContractItem::Action(action) = item {
            let params: Vec<(String, MirType, bool)> = action
                .params
                .iter()
                .map(|p| (p.name.clone(), lower_type(&p.ty), p.is_mut))
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");

            let auth_check = action.by.as_ref().map(|b| match b {
                AuthClause::Caller => MirValue::Caller,
                AuthClause::Owner => MirValue::Owner,
                AuthClause::Anyone => MirValue::Bool(true),
                AuthClause::Expr(e) => lower_value_scoped(e, has_owner_param),
            });

            let automated_interval = action
                .automated
                .as_ref()
                .map(|a| lower_value_scoped(&a.interval, has_owner_param));

            let mut stmts = Vec::new();
            if let Some(auto) = &action.automated {
                if let Some(cond) = &auto.condition {
                    stmts.push(MirStmt::Require {
                        cond: lower_value_scoped(cond, has_owner_param),
                        reason: None,
                    });
                }
            }
            for req in &action.requires {
                stmts.push(MirStmt::Require {
                    cond: lower_value_scoped(&req.condition, has_owner_param),
                    reason: None,
                });
            }
            let param_types: HashMap<String, String> = action
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.name.clone()))
                .collect();
            let mut ret_val = None;
            for s in &action.body {
                if let Stmt::Return { value: Some(v), .. } = s {
                    ret_val = Some(lower_value_scoped(v, has_owner_param));
                } else {
                    lower_stmt_into(s, has_owner_param, &param_types, &res_balance_fields, &mut stmts);
                }
            }
            for em in &action.emits {
                stmts.push(MirStmt::Emit {
                    event_name: em.event_name.clone(),
                    args: em.args.iter().map(|a| lower_value_scoped(a, has_owner_param)).collect(),
                });
            }

            functions.push(MirFunction {
                name: action.name.clone(),
                is_action: true,
                automated: action.automated.is_some(),
                automated_interval,
                auth_check,
                params,
                ret_ty: action.ret_ty.as_ref().map(lower_type).unwrap_or(MirType::Unit),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts,
                    terminator: MirTerminator::Return(ret_val),
                }],
            });
        } else if let ContractItem::View(view) = item {
            let params: Vec<(String, MirType, bool)> = view
                .params
                .iter()
                .map(|p| (p.name.clone(), lower_type(&p.ty), p.is_mut))
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");
            let param_types: HashMap<String, String> = view
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.name.clone()))
                .collect();
            let mut stmts = Vec::new();
            let mut ret_val = None;
            for s in &view.body {
                if let Stmt::Return { value: Some(v), .. } = s {
                    ret_val = Some(lower_value_scoped(v, has_owner_param));
                } else {
                    lower_stmt_into(s, has_owner_param, &param_types, &res_balance_fields, &mut stmts);
                }
            }
            functions.push(MirFunction {
                name: view.name.clone(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params,
                ret_ty: lower_type(&view.ret_ty),
                blocks: vec![MirBlock {
                    id: 0,
                    stmts,
                    terminator: MirTerminator::Return(ret_val),
                }],
            });
        }
    }

    if init_fn.is_none() {
        let mut default_stmts = Vec::new();
        for ent in &entity_order {
            if !used_entity_types.contains(&ent.name) {
                continue;
            }
            for f in &ent.fields {
                if let Some(def) = &f.default {
                    push_assign_stmts(
                        &mut default_stmts,
                        MirValue::Field { base: ent.name.clone(), field: f.name.clone() },
                        lower_value_scoped(def, false),
                    );
                }
            }
        }
        if !default_stmts.is_empty() {
            init_fn = Some(MirFunction {
                name: "init".into(),
                is_action: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::Unit,
                blocks: vec![MirBlock {
                    id: 0,
                    stmts: default_stmts,
                    terminator: MirTerminator::Return(None),
                }],
            });
        }
    }

    MirModule {
        name: contract.name.clone(),
        version: contract.version.unwrap_or(1),
        events,
        init: init_fn,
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
        "Amount" => {
            let bits = ty
                .args
                .first()
                .map(|inner| match inner.name.as_str() {
                    "u8" | "i8" => 8,
                    "u16" | "i16" => 16,
                    "u32" | "i32" => 32,
                    "u64" | "i64" => 64,
                    "u128" | "i128" => 128,
                    "u256" | "i256" => 256,
                    _ => 128,
                })
                .unwrap_or(128);
            MirType::Amount {
                bits,
                decimals: ty.decimals.unwrap_or(0),
            }
        }
        "List" => {
            let elem = ty.args.first().map(lower_type).unwrap_or(MirType::Uint(256));
            MirType::List(Box::new(elem))
        }
        "Array" => {
            let elem = ty.args.first().map(lower_type).unwrap_or(MirType::Uint(256));
            let len = ty.args.get(1).and_then(|t| t.name.parse::<u64>().ok()).unwrap_or(0);
            MirType::Array { elem: Box::new(elem), len }
        }
        "Map" | "Dict" => {
            let key = ty.args.first().map(lower_type).unwrap_or(MirType::Address);
            let value = ty.args.get(1).map(lower_type).unwrap_or(MirType::Uint(256));
            MirType::Map { key: Box::new(key), value: Box::new(value) }
        }
        other => MirType::Record(other.to_string()),
    }
}

fn push_assign_stmts(out: &mut Vec<MirStmt>, target: MirValue, value: MirValue) {
    if let MirValue::MapLiteral(entries) = value {
        for (k, v) in entries {
            push_assign_stmts(
                out,
                MirValue::Index {
                    base: Box::new(target.clone()),
                    index: Box::new(k),
                },
                v,
            );
        }
    } else {
        out.push(MirStmt::Assign { target, value });
    }
}

fn pick_balance_field(fields: &[Field]) -> Option<String> {
    if let Some(f) = fields
        .iter()
        .find(|f| f.ty.name == "Amount" && (f.name == "amount" || f.name == "balance"))
    {
        return Some(f.name.clone());
    }
    if let Some(f) = fields.iter().find(|f| f.ty.name == "Amount") {
        return Some(f.name.clone());
    }
    if let Some(f) = fields
        .iter()
        .find(|f| f.name == "amount" || f.name == "balance")
    {
        return Some(f.name.clone());
    }
    fields
        .iter()
        .find(|f| {
            matches!(
                f.ty.name.as_str(),
                "u8" | "u16" | "u32" | "u64" | "u128" | "u256" | "i8" | "i16" | "i32" | "i64"
                    | "i128" | "i256"
            )
        })
        .map(|f| f.name.clone())
}

fn lower_resource_target(
    expr: &Expr,
    has_owner_param: bool,
    param_types: &HashMap<String, String>,
    res_balance_fields: &HashMap<String, String>,
) -> MirValue {
    if let Expr::Ident(name, _) = expr {
        if let Some(rec_ty) = param_types.get(name) {
            if let Some(field) = res_balance_fields.get(rec_ty) {
                return MirValue::Field {
                    base: name.clone(),
                    field: field.clone(),
                };
            }
        }
    }
    lower_value_scoped(expr, has_owner_param)
}

fn lower_stmt_into(
    stmt: &Stmt,
    has_owner_param: bool,
    param_types: &HashMap<String, String>,
    res_balance_fields: &HashMap<String, String>,
    out: &mut Vec<MirStmt>,
) {
    match stmt {
        Stmt::Let { name, value, .. } => {
            if let Expr::Binary { op, left, right, .. } = value {
                out.push(MirStmt::CheckedBinOp {
                    dst: name.clone(),
                    op: lower_binop(op),
                    lhs: lower_value_scoped(left, has_owner_param),
                    rhs: lower_value_scoped(right, has_owner_param),
                    ty: MirType::Uint(128),
                });
            } else {
                push_assign_stmts(
                    out,
                    MirValue::Local(name.clone()),
                    lower_value_scoped(value, has_owner_param),
                );
            }
        }
        Stmt::Assign { target, value, .. } => {
            push_assign_stmts(
                out,
                lower_value_scoped(target, has_owner_param),
                lower_value_scoped(value, has_owner_param),
            );
        }
        Stmt::Transfer { amount, from, to, .. } => out.push(MirStmt::Transfer {
            amount: lower_value_scoped(amount, has_owner_param),
            from: lower_resource_target(from, has_owner_param, param_types, res_balance_fields),
            to: lower_resource_target(to, has_owner_param, param_types, res_balance_fields),
        }),
        Stmt::Mint { amount, to, .. } => out.push(MirStmt::Mint {
            amount: lower_value_scoped(amount, has_owner_param),
            to: lower_resource_target(to, has_owner_param, param_types, res_balance_fields),
        }),
        Stmt::Burn { amount, from, .. } => out.push(MirStmt::Burn {
            amount: lower_value_scoped(amount, has_owner_param),
            from: lower_resource_target(from, has_owner_param, param_types, res_balance_fields),
        }),
        Stmt::Create { type_name, .. } => out.push(MirStmt::Create {
            type_name: type_name.clone(),
        }),
        Stmt::Destroy { target, .. } => out.push(MirStmt::Destroy {
            target: lower_value_scoped(target, has_owner_param),
        }),
        Stmt::Call { target, args, .. } => out.push(MirStmt::ExternalCall {
            target: target.clone(),
            args: args.iter().map(|a| lower_value_scoped(a, has_owner_param)).collect(),
        }),
        _ => {}
    }
}

fn lower_binop(op: &BinOp) -> MirBinOp {
    match op {
        BinOp::Add => MirBinOp::Add,
        BinOp::Sub => MirBinOp::Sub,
        BinOp::Mul => MirBinOp::Mul,
        BinOp::Div => MirBinOp::Div,
        BinOp::Rem => MirBinOp::Rem,
        BinOp::Eq => MirBinOp::Eq,
        BinOp::NotEq => MirBinOp::NotEq,
        BinOp::Lt => MirBinOp::Lt,
        BinOp::LtEq => MirBinOp::LtEq,
        BinOp::Gt => MirBinOp::Gt,
        BinOp::GtEq => MirBinOp::GtEq,
        BinOp::And => MirBinOp::And,
        BinOp::Or => MirBinOp::Or,
    }
}

fn lower_value_scoped(expr: &Expr, has_owner_param: bool) -> MirValue {
    match expr {
        Expr::Ident(n, _) => MirValue::Local(n.clone()),
        Expr::Caller(_) => MirValue::Caller,
        Expr::Owner(_) => {
            if has_owner_param {
                MirValue::Local("owner".to_string())
            } else {
                MirValue::Owner
            }
        }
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
        Expr::Index { base, index, .. } => MirValue::Index {
            base: Box::new(lower_value_scoped(base, has_owner_param)),
            index: Box::new(lower_value_scoped(index, has_owner_param)),
        },
        Expr::DictLiteral { entries, .. } => MirValue::MapLiteral(
            entries
                .iter()
                .map(|(k, v)| (lower_value_scoped(k, has_owner_param), lower_value_scoped(v, has_owner_param)))
                .collect(),
        ),
        Expr::Not(inner, _) => MirValue::Not(Box::new(lower_value_scoped(inner, has_owner_param))),
        Expr::Binary { op, left, right, .. } => MirValue::Binary {
            op: lower_binop(op),
            lhs: Box::new(lower_value_scoped(left, has_owner_param)),
            rhs: Box::new(lower_value_scoped(right, has_owner_param)),
        },
        _ => MirValue::Local("expr".to_string()),
    }
}

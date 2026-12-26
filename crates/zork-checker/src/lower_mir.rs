//! Lowers checked Zork AST contracts into typed Control-Flow `MirModule`.

use std::collections::{HashMap, HashSet};

use zork_ir::mir::*;
use zork_syntax::ast::*;

const MAX_INLINE_DEPTH: usize = 8;
const MAX_CONST_DEPTH: usize = 16;

struct LowerCtx<'a> {
    has_owner_param: bool,
    enum_names: &'a HashSet<String>,
    enums: &'a HashMap<String, HashMap<String, usize>>,
    consts: &'a HashMap<String, (Expr, MirType)>,
    roles: &'a HashMap<String, Expr>,
    record_fields: &'a HashMap<(String, String), MirType>,
    res_balance_fields: &'a HashMap<String, String>,
    helpers: &'a HashMap<String, &'a HelperDecl>,
    helper_ret_types: &'a HashMap<String, MirType>,
}

#[derive(Clone)]
struct FnScope {
    local_types: HashMap<String, MirType>,
    record_vars: HashMap<String, String>,
    subst: HashMap<String, MirValue>,
    shadowed: HashSet<String>,
}

struct CfgBuilder {
    blocks: Vec<MirBlock>,
    current_bb: usize,
    terminated: bool,
    tmp_counter: usize,
    inline_counter: usize,
}

impl CfgBuilder {
    fn new() -> Self {
        Self {
            blocks: vec![MirBlock {
                id: 0,
                stmts: Vec::new(),
                terminator: MirTerminator::Return(None),
            }],
            current_bb: 0,
            terminated: false,
            tmp_counter: 0,
            inline_counter: 0,
        }
    }

    fn fresh_tmp(&mut self) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("__tmp_{id}")
    }

    fn alloc_block(&mut self) -> usize {
        let id = self.blocks.len();
        self.blocks.push(MirBlock {
            id,
            stmts: Vec::new(),
            terminator: MirTerminator::Return(None),
        });
        id
    }

    fn push_stmt(&mut self, stmt: MirStmt) {
        if !self.terminated {
            self.blocks[self.current_bb].stmts.push(stmt);
        }
    }

    fn terminate(&mut self, term: MirTerminator) {
        if !self.terminated {
            self.blocks[self.current_bb].terminator = term;
            self.terminated = true;
        }
    }

    fn switch_to(&mut self, bb_id: usize) {
        self.current_bb = bb_id;
        self.terminated = false;
    }
}

pub fn lower_contract_to_mir(contract: &Contract) -> MirModule {
    let mut entity_map: HashMap<String, &EntityDecl> = HashMap::new();
    let mut entity_order: Vec<&EntityDecl> = Vec::new();
    let mut singleton_records: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut record_seeds: std::collections::BTreeMap<String, Vec<MirValue>> = std::collections::BTreeMap::new();
    let mut res_balance_fields: HashMap<String, String> = HashMap::new();
    let mut used_entity_types: HashSet<String> = HashSet::new();
    let mut helpers: HashMap<String, &HelperDecl> = HashMap::new();
    let mut enum_names: HashSet<String> = HashSet::new();
    let mut enums: HashMap<String, HashMap<String, usize>> = HashMap::new();
    let mut roles: HashMap<String, Expr> = HashMap::new();
    let mut const_decls: Vec<&ConstDecl> = Vec::new();
    let mut record_fields: HashMap<(String, String), MirType> = HashMap::new();

    // Pre-pass: collect enum names so `lower_type_with_enums` classifies Enum types as Uint(8).
    for item in &contract.items {
        if let ContractItem::Enum(e) = item {
            enum_names.insert(e.name.clone());
            let mut map = HashMap::new();
            for (idx, v) in e.variants.iter().enumerate() {
                map.insert(v.clone(), idx);
            }
            enums.insert(e.name.clone(), map);
        }
    }

    let mut consts: HashMap<String, (Expr, MirType)> = HashMap::new();
    let mut helper_ret_types: HashMap<String, MirType> = HashMap::new();

    for item in &contract.items {
        match item {
            ContractItem::Const(c) => {
                const_decls.push(c);
                consts.insert(
                    c.name.clone(),
                    (c.value.clone(), lower_type_with_enums(&c.ty, &enum_names)),
                );
            }
            ContractItem::Role(r) => {
                roles.insert(r.name.clone(), r.target.clone());
            }
            ContractItem::Helper(h) => {
                helpers.entry(h.name.clone()).or_insert(h);
                if let Some(rt) = &h.ret_ty {
                    helper_ret_types.insert(
                        h.name.clone(),
                        lower_type_with_enums(rt, &enum_names),
                    );
                }
            }
            ContractItem::Resource(r) => {
                if let Some(bf) = pick_balance_field(&r.fields) {
                    res_balance_fields.insert(r.name.clone(), bf);
                }
                for f in &r.fields {
                    record_fields.insert(
                        (r.name.clone(), f.name.clone()),
                        lower_type_with_enums(&f.ty, &enum_names),
                    );
                }
            }
            ContractItem::Entity(e) => {
                if let Some(bf) = pick_balance_field(&e.fields) {
                    res_balance_fields.insert(e.name.clone(), bf);
                }
                for f in &e.fields {
                    record_fields.insert(
                        (e.name.clone(), f.name.clone()),
                        lower_type_with_enums(&f.ty, &enum_names),
                    );
                }
                if e.is_singleton {
                    singleton_records.insert(e.name.clone());
                }
                if !e.seeds.is_empty() {
                    let lowered_seeds: Vec<MirValue> = e.seeds.iter().map(lower_seed_expr).collect();
                    record_seeds.insert(e.name.clone(), lowered_seeds);
                }
                entity_map.insert(e.name.clone(), e);
                entity_order.push(e);
            }
            ContractItem::Struct(s) => {
                for f in &s.fields {
                    record_fields.insert(
                        (s.name.clone(), f.name.clone()),
                        lower_type_with_enums(&f.ty, &enum_names),
                    );
                }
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
    let _ = const_decls;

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
                    .map(|p| (p.name.clone(), lower_type_with_enums(&p.ty, &enum_names)))
                    .collect(),
                indexed: ev.indexed.clone(),
            });
        } else if let ContractItem::Init(init) = item {
            let params: Vec<(String, MirType, bool)> = init
                .params
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        lower_type_with_enums(&p.ty, &enum_names),
                        p.is_mut,
                    )
                })
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");
            let ctx = LowerCtx {
                has_owner_param,
                enum_names: &enum_names,
                enums: &enums,
                consts: &consts,
                roles: &roles,
                record_fields: &record_fields,
                res_balance_fields: &res_balance_fields,
                helpers: &helpers,
                helper_ret_types: &helper_ret_types,
            };
            let mut scope = make_fn_scope(&init.params, &enum_names, &entity_order, &res_balance_fields);
            let mut cfg = CfgBuilder::new();

            for req in &init.requires {
                let cond = lower_expr_cfg(
                    &req.condition,
                    &ctx,
                    &mut scope,
                    &mut cfg,
                    0,
                    None,
                    Some(&MirType::Bool),
                );
                cfg.push_stmt(MirStmt::Require { cond, reason: None });
            }

            // Lower entity field defaults for init params first, then remaining entities
            // with defaults (keyed by entity type name -> canonical bytes32(0) slot).
            let mut initialized_entities: HashSet<String> = HashSet::new();
            for p in &init.params {
                if let Some(ent) = entity_map.get(&p.ty.name) {
                    initialized_entities.insert(ent.name.clone());
                    for f in &ent.fields {
                        if let Some(def) = &f.default {
                            let fty = lower_type_with_enums(&f.ty, &enum_names);
                            let val = lower_expr_cfg(def, &ctx, &mut scope, &mut cfg, 0, None, Some(&fty));
                            push_assign_cfg(
                                &mut cfg,
                                MirValue::Field {
                                    base: p.name.clone(),
                                    field: f.name.clone(),
                                },
                                val,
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
                        let fty = lower_type_with_enums(&f.ty, &enum_names);
                        let val = lower_expr_cfg(def, &ctx, &mut scope, &mut cfg, 0, None, Some(&fty));
                        push_assign_cfg(
                            &mut cfg,
                            MirValue::Field {
                                base: ent.name.clone(),
                                field: f.name.clone(),
                            },
                            val,
                        );
                    }
                }
            }

            for s in &init.body {
                lower_stmt_cfg(s, &ctx, &mut scope, &mut cfg, 0, &[], None, None);
            }
            if !cfg.terminated {
                cfg.terminate(MirTerminator::Return(None));
            }
            init_fn = Some(MirFunction {
                name: "init".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params,
                ret_ty: MirType::Unit,
                blocks: cfg.blocks,
            });
        } else if let ContractItem::Action(action) = item {
            let params: Vec<(String, MirType, bool)> = action
                .params
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        lower_type_with_enums(&p.ty, &enum_names),
                        p.is_mut,
                    )
                })
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");
            let ctx = LowerCtx {
                has_owner_param,
                enum_names: &enum_names,
                enums: &enums,
                consts: &consts,
                roles: &roles,
                record_fields: &record_fields,
                res_balance_fields: &res_balance_fields,
                helpers: &helpers,
                helper_ret_types: &helper_ret_types,
            };
            let mut scope = make_fn_scope(&action.params, &enum_names, &entity_order, &res_balance_fields);

            let auth_check = action.by.as_ref().map(|b| match b {
                AuthClause::Caller => MirValue::Caller,
                AuthClause::Owner => {
                    if has_owner_param {
                        MirValue::Local("owner".to_string())
                    } else {
                        MirValue::Owner
                    }
                }
                AuthClause::Anyone => MirValue::Bool(true),
                AuthClause::Expr(e) => lower_pure_expr(e, &ctx, &scope, 0),
            });

            let automated_interval = action
                .automated
                .as_ref()
                .map(|a| lower_pure_expr(&a.interval, &ctx, &scope, 0));

            let mut cfg = CfgBuilder::new();
            if let Some(auto) = &action.automated {
                if let Some(cond) = &auto.condition {
                    let c = lower_expr_cfg(
                        cond,
                        &ctx,
                        &mut scope,
                        &mut cfg,
                        0,
                        None,
                        Some(&MirType::Bool),
                    );
                    cfg.push_stmt(MirStmt::Require { cond: c, reason: None });
                }
            }
            for req in &action.requires {
                let c = lower_expr_cfg(
                    &req.condition,
                    &ctx,
                    &mut scope,
                    &mut cfg,
                    0,
                    None,
                    Some(&MirType::Bool),
                );
                cfg.push_stmt(MirStmt::Require { cond: c, reason: None });
            }

            let ret_ty = action
                .ret_ty
                .as_ref()
                .map(|t| lower_type_with_enums(t, &enum_names))
                .unwrap_or(MirType::Unit);

            for s in &action.body {
                lower_stmt_cfg(
                    s,
                    &ctx,
                    &mut scope,
                    &mut cfg,
                    0,
                    &action.emits,
                    Some(&ret_ty),
                    None,
                );
            }
            if !cfg.terminated {
                emit_action_emits(&action.emits, &ctx, &mut scope, &mut cfg);
                cfg.terminate(MirTerminator::Return(None));
            }

            functions.push(MirFunction {
                name: action.name.clone(),
                is_action: true,
                is_payable: action.is_payable,
                automated: action.automated.is_some(),
                automated_interval,
                auth_check,
                params,
                ret_ty,
                blocks: cfg.blocks,
            });
        } else if let ContractItem::View(view) = item {
            let params: Vec<(String, MirType, bool)> = view
                .params
                .iter()
                .map(|p| {
                    (
                        p.name.clone(),
                        lower_type_with_enums(&p.ty, &enum_names),
                        p.is_mut,
                    )
                })
                .collect();
            let has_owner_param = params.iter().any(|(n, _, _)| n == "owner");
            let ctx = LowerCtx {
                has_owner_param,
                enum_names: &enum_names,
                enums: &enums,
                consts: &consts,
                roles: &roles,
                record_fields: &record_fields,
                res_balance_fields: &res_balance_fields,
                helpers: &helpers,
                helper_ret_types: &helper_ret_types,
            };
            let mut scope = make_fn_scope(&view.params, &enum_names, &entity_order, &res_balance_fields);
            let mut cfg = CfgBuilder::new();
            let ret_ty = lower_type_with_enums(&view.ret_ty, &enum_names);

            for s in &view.body {
                lower_stmt_cfg(s, &ctx, &mut scope, &mut cfg, 0, &[], Some(&ret_ty), None);
            }
            if !cfg.terminated {
                cfg.terminate(MirTerminator::Return(None));
            }

            functions.push(MirFunction {
                name: view.name.clone(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params,
                ret_ty,
                blocks: cfg.blocks,
            });
        }
    }

    if init_fn.is_none() {
        let mut default_cfg = CfgBuilder::new();
        let ctx = LowerCtx {
            has_owner_param: false,
            enum_names: &enum_names,
            enums: &enums,
            consts: &consts,
            roles: &roles,
            record_fields: &record_fields,
            res_balance_fields: &res_balance_fields,
            helpers: &helpers,
            helper_ret_types: &helper_ret_types,
        };
        let mut scope = FnScope {
            local_types: HashMap::new(),
            record_vars: HashMap::new(),
            subst: HashMap::new(),
            shadowed: HashSet::new(),
        };
        for ent in &entity_order {
            if !used_entity_types.contains(&ent.name) {
                continue;
            }
            for f in &ent.fields {
                if let Some(def) = &f.default {
                    let fty = lower_type_with_enums(&f.ty, &enum_names);
                    let val = lower_expr_cfg(def, &ctx, &mut scope, &mut default_cfg, 0, None, Some(&fty));
                    push_assign_cfg(
                        &mut default_cfg,
                        MirValue::Field {
                            base: ent.name.clone(),
                            field: f.name.clone(),
                        },
                        val,
                    );
                }
            }
        }
        if !default_cfg.blocks[0].stmts.is_empty() {
            default_cfg.terminate(MirTerminator::Return(None));
            init_fn = Some(MirFunction {
                name: "init".into(),
                is_action: false,
                is_payable: false,
                automated: false,
                automated_interval: None,
                auth_check: None,
                params: vec![],
                ret_ty: MirType::Unit,
                blocks: default_cfg.blocks,
            });
        }
    }

    MirModule {
        name: contract.name.clone(),
        version: contract.version.unwrap_or(1),
        events,
        singleton_records,
        record_seeds,
        init: init_fn,
        functions,
    }
}

fn lower_seed_expr(expr: &Expr) -> MirValue {
    match expr {
        Expr::Str(s, _) => MirValue::Str(s.clone()),
        Expr::Int(n, _) => MirValue::Int(n.clone()),
        Expr::Hex(h, _) => MirValue::Int(h.clone()),
        Expr::Bool(b, _) => MirValue::Bool(*b),
        Expr::Caller(_) => MirValue::Caller,
        Expr::Owner(_) => MirValue::Owner,
        Expr::Ident(name, _) => MirValue::Local(name.clone()),
        Expr::FieldAccess { base, field, .. } => {
            let base_name = match base.as_ref() {
                Expr::Ident(n, _) => n.clone(),
                Expr::Caller(_) => "caller".to_string(),
                Expr::Owner(_) => "owner".to_string(),
                other => crate::fmt_expr(other),
            };
            MirValue::Field {
                base: base_name,
                field: field.clone(),
            }
        }
        other => MirValue::Str(crate::fmt_expr(other)),
    }
}

fn make_fn_scope(
    params: &[Param],
    enum_names: &HashSet<String>,
    entity_order: &[&EntityDecl],
    res_balance_fields: &HashMap<String, String>,
) -> FnScope {
    let mut local_types = HashMap::new();
    let mut record_vars = HashMap::new();
    let mut shadowed = HashSet::new();
    for ent in entity_order {
        record_vars.insert(ent.name.clone(), ent.name.clone());
    }
    for rname in res_balance_fields.keys() {
        record_vars.insert(rname.clone(), rname.clone());
    }
    for p in params {
        let ty = lower_type_with_enums(&p.ty, enum_names);
        if let MirType::Record(ref r) = ty {
            record_vars.insert(p.name.clone(), r.clone());
        }
        local_types.insert(p.name.clone(), ty);
        shadowed.insert(p.name.clone());
    }
    FnScope {
        local_types,
        record_vars,
        subst: HashMap::new(),
        shadowed,
    }
}

fn lower_type_with_enums(ty: &TypeExpr, enum_names: &HashSet<String>) -> MirType {
    if enum_names.contains(&ty.name) {
        return MirType::Uint(8);
    }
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
            let elem = ty
                .args
                .first()
                .map(|t| lower_type_with_enums(t, enum_names))
                .unwrap_or(MirType::Uint(256));
            MirType::List(Box::new(elem))
        }
        "Array" => {
            let elem = ty
                .args
                .first()
                .map(|t| lower_type_with_enums(t, enum_names))
                .unwrap_or(MirType::Uint(256));
            let len = ty
                .args
                .get(1)
                .and_then(|t| t.name.parse::<u64>().ok())
                .unwrap_or(0);
            MirType::Array {
                elem: Box::new(elem),
                len,
            }
        }
        "Map" | "Dict" => {
            let key = ty
                .args
                .first()
                .map(|t| lower_type_with_enums(t, enum_names))
                .unwrap_or(MirType::Address);
            let value = ty
                .args
                .get(1)
                .map(|t| lower_type_with_enums(t, enum_names))
                .unwrap_or(MirType::Uint(256));
            MirType::Map {
                key: Box::new(key),
                value: Box::new(value),
            }
        }
        other => MirType::Record(other.to_string()),
    }
}

fn push_assign_cfg(cfg: &mut CfgBuilder, target: MirValue, value: MirValue) {
    if let MirValue::MapLiteral(entries) = value {
        for (k, v) in entries {
            push_assign_cfg(
                cfg,
                MirValue::Index {
                    base: Box::new(target.clone()),
                    index: Box::new(k),
                },
                v,
            );
        }
    } else {
        cfg.push_stmt(MirStmt::Assign { target, value });
    }
}

fn emit_action_emits(
    emits: &[EmitClause],
    ctx: &LowerCtx<'_>,
    scope: &mut FnScope,
    cfg: &mut CfgBuilder,
) {
    for em in emits {
        let args = em
            .args
            .iter()
            .map(|a| lower_expr_cfg(a, ctx, scope, cfg, 0, None, None))
            .collect();
        cfg.push_stmt(MirStmt::Emit {
            event_name: em.event_name.clone(),
            args,
        });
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
    ctx: &LowerCtx<'_>,
    scope: &mut FnScope,
    cfg: &mut CfgBuilder,
    depth: usize,
) -> MirValue {
    if let Expr::Ident(name, _) = expr {
        if let Some(subst_val) = scope.subst.get(name) {
            if let MirValue::Local(ref real_name) = subst_val {
                if let Some(rec_ty) = scope.record_vars.get(real_name) {
                    if let Some(field) = ctx.res_balance_fields.get(rec_ty) {
                        return MirValue::Field {
                            base: real_name.clone(),
                            field: field.clone(),
                        };
                    }
                }
            }
            return subst_val.clone();
        }
        if let Some(rec_ty) = scope.record_vars.get(name) {
            if let Some(field) = ctx.res_balance_fields.get(rec_ty) {
                return MirValue::Field {
                    base: name.clone(),
                    field: field.clone(),
                };
            }
        }
    }
    lower_expr_cfg(expr, ctx, scope, cfg, depth, None, None)
}

fn infer_value_mir_type(val: &MirValue, ctx: &LowerCtx<'_>, scope: &FnScope) -> Option<MirType> {
    match val {
        MirValue::Local(n) => {
            if n == "timestamp" && !scope.shadowed.contains(n) {
                Some(MirType::Uint(64))
            } else if n == "msg_value" && !scope.shadowed.contains(n) {
                Some(MirType::Uint(256))
            } else {
                scope.local_types.get(n).cloned()
            }
        }
        MirValue::Field { base, field } => {
            if let Some(rec_name) = scope.record_vars.get(base) {
                if let Some(t) = ctx.record_fields.get(&(rec_name.clone(), field.clone())) {
                    return Some(t.clone());
                }
            }
            // Support nested field chains flattened as `a.b`
            if let Some((root, rest)) = base.split_once('.') {
                if let Some(MirType::Record(mut cur_rec)) = scope.local_types.get(root).cloned() {
                    let mut ok = true;
                    for seg in rest.split('.') {
                        if let Some(MirType::Record(next_rec)) =
                            ctx.record_fields.get(&(cur_rec.clone(), seg.to_string()))
                        {
                            cur_rec = next_rec.clone();
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        if let Some(t) = ctx.record_fields.get(&(cur_rec, field.clone())) {
                            return Some(t.clone());
                        }
                    }
                }
            }
            ctx.record_fields.get(&(base.clone(), field.clone())).cloned()
        }
        MirValue::Index { base, .. } => match infer_value_mir_type(base, ctx, scope)? {
            MirType::Map { value, .. } => Some(*value),
            MirType::Array { elem, .. } => Some(*elem),
            MirType::List(elem) => Some(*elem),
            _ => None,
        },
        MirValue::Bool(_) => Some(MirType::Bool),
        MirValue::Caller | MirValue::Owner => Some(MirType::Address),
        MirValue::Str(_) => Some(MirType::String),
        MirValue::Int(s) => {
            let (digits, suffix) = zork_ir::mir::split_int_suffix(s);
            if let Some(ty) = suffix.and_then(zork_ir::mir::int_suffix_to_mir_type) {
                Some(ty)
            } else if digits.starts_with('-') {
                Some(MirType::Int(128))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn infer_expr_mir_type(expr: &Expr, ctx: &LowerCtx<'_>, scope: &FnScope) -> Option<MirType> {
    match expr {
        Expr::Ident(n, _) => {
            if let Some(v) = scope.subst.get(n) {
                return infer_value_mir_type(v, ctx, scope);
            }
            if scope.shadowed.contains(n) {
                return scope.local_types.get(n).cloned();
            }
            if let Some((_, cty)) = ctx.consts.get(n) {
                return Some(cty.clone());
            }
            if let Some(role_target) = ctx.roles.get(n) {
                return infer_expr_mir_type(role_target, ctx, scope);
            }
            if n == "timestamp" {
                return Some(MirType::Uint(64));
            }
            if n == "msg_value" {
                return Some(MirType::Uint(256));
            }
            scope.local_types.get(n).cloned()
        }
        Expr::FieldAccess { base, field, .. } => {
            if let Expr::Ident(ename, _) = base.as_ref() {
                if !scope.shadowed.contains(ename) {
                    if let Some(variants) = ctx.enums.get(ename) {
                        if variants.contains_key(field) {
                            return Some(MirType::Uint(8));
                        }
                    }
                }
            }
            if let Some(MirType::Record(rec_name)) = infer_expr_mir_type(base, ctx, scope) {
                ctx.record_fields.get(&(rec_name, field.clone())).cloned()
            } else {
                None
            }
        }
        Expr::Index { base, .. } => match infer_expr_mir_type(base, ctx, scope)? {
            MirType::Map { value, .. } => Some(*value),
            MirType::Array { elem, .. } => Some(*elem),
            MirType::List(elem) => Some(*elem),
            _ => None,
        },
        Expr::Call { name, .. } => ctx.helper_ret_types.get(name).cloned(),
        Expr::Bool(_, _) | Expr::Not(_, _) => Some(MirType::Bool),
        Expr::Caller(_) | Expr::Owner(_) => Some(MirType::Address),
        Expr::Str(_, _) => Some(MirType::String),
        Expr::Old(inner, _) => infer_expr_mir_type(inner, ctx, scope),
        Expr::Binary { op, left, right, .. } => match op {
            BinOp::Eq
            | BinOp::NotEq
            | BinOp::Lt
            | BinOp::LtEq
            | BinOp::Gt
            | BinOp::GtEq
            | BinOp::And
            | BinOp::Or => Some(MirType::Bool),
            BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
                if matches!(op, BinOp::Sub) && matches!(left.as_ref(), Expr::Int(v, _) if v == "0") {
                    if let Some(rt) = infer_expr_mir_type(right, ctx, scope) {
                        return Some(to_signed_if_unsigned(rt));
                    }
                    return Some(MirType::Int(128));
                }
                let lt = infer_expr_mir_type(left, ctx, scope);
                let rt = infer_expr_mir_type(right, ctx, scope);
                combine_numeric_types(lt, rt)
            }
        },
        _ => None,
    }
}

fn to_signed_if_unsigned(ty: MirType) -> MirType {
    match ty {
        MirType::Int(b) => MirType::Int(b),
        MirType::Uint(b) => MirType::Int(b),
        MirType::Amount { bits, .. } => MirType::Int(bits),
        _ => MirType::Int(128),
    }
}

fn combine_numeric_types(lt: Option<MirType>, rt: Option<MirType>) -> Option<MirType> {
    match (lt, rt) {
        (Some(a @ MirType::Amount { .. }), _) => Some(a),
        (_, Some(b @ MirType::Amount { .. })) => Some(b),
        (Some(MirType::Int(b1)), Some(MirType::Int(b2))) => Some(MirType::Int(b1.max(b2))),
        (Some(MirType::Uint(b1)), Some(MirType::Uint(b2))) => Some(MirType::Uint(b1.max(b2))),
        (Some(MirType::Int(b1)), Some(MirType::Uint(b2)))
        | (Some(MirType::Uint(b2)), Some(MirType::Int(b1))) => Some(MirType::Int(b1.max(b2))),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (Some(a), Some(_)) => Some(a),
        (None, None) => None,
    }
}

fn lower_pure_expr(expr: &Expr, ctx: &LowerCtx<'_>, scope: &FnScope, depth: usize) -> MirValue {
    match expr {
        Expr::Ident(n, _) => {
            if let Some(v) = scope.subst.get(n) {
                return v.clone();
            }
            if !scope.shadowed.contains(n) && depth < MAX_CONST_DEPTH {
                if let Some((ce, _)) = ctx.consts.get(n) {
                    return lower_pure_expr(ce, ctx, scope, depth + 1);
                }
                if let Some(re) = ctx.roles.get(n) {
                    return lower_pure_expr(re, ctx, scope, depth + 1);
                }
            }
            MirValue::Local(n.clone())
        }
        Expr::Caller(_) => MirValue::Caller,
        Expr::Owner(_) => {
            if ctx.has_owner_param {
                MirValue::Local("owner".to_string())
            } else {
                MirValue::Owner
            }
        }
        Expr::Bool(b, _) => MirValue::Bool(*b),
        Expr::Int(v, _) | Expr::Decimal(v, _) | Expr::Hex(v, _) => MirValue::Int(v.clone()),
        Expr::Str(s, _) => MirValue::Str(s.clone()),
        Expr::FieldAccess { base, field, .. } => {
            if let Expr::Ident(ename, _) = base.as_ref() {
                if !scope.shadowed.contains(ename) {
                    if let Some(variants) = ctx.enums.get(ename) {
                        if let Some(&idx) = variants.get(field) {
                            return MirValue::Int(idx.to_string());
                        }
                    }
                }
            }
            let lowered_base = lower_pure_expr(base, ctx, scope, depth);
            let base_name = match lowered_base {
                MirValue::Local(n) => n,
                MirValue::Field { base: b, field: f } => format!("{b}.{f}"),
                _ => "expr".to_string(),
            };
            MirValue::Field {
                base: base_name,
                field: field.clone(),
            }
        }
        Expr::Index { base, index, .. } => MirValue::Index {
            base: Box::new(lower_pure_expr(base, ctx, scope, depth)),
            index: Box::new(lower_pure_expr(index, ctx, scope, depth)),
        },
        Expr::DictLiteral { entries, .. } => MirValue::MapLiteral(
            entries
                .iter()
                .map(|(k, v)| {
                    (
                        lower_pure_expr(k, ctx, scope, depth),
                        lower_pure_expr(v, ctx, scope, depth),
                    )
                })
                .collect(),
        ),
        Expr::Not(inner, _) => MirValue::Not(Box::new(lower_pure_expr(inner, ctx, scope, depth))),
        Expr::Binary { op: BinOp::Sub, left, right, .. }
            if matches!(left.as_ref(), Expr::Int(v, _) if v == "0") =>
        {
            let rv = lower_pure_expr(right, ctx, scope, depth);
            if let MirValue::Int(v) = rv {
                let (digits, suffix) = zork_ir::mir::split_int_suffix(&v);
                if digits == "0" {
                    MirValue::Int(suffix.map_or_else(|| "0".to_string(), |suf| format!("0{suf}")))
                } else if let Some(rest) = v.strip_prefix('-') {
                    MirValue::Int(rest.to_string())
                } else {
                    MirValue::Int(format!("-{v}"))
                }
            } else {
                MirValue::Binary {
                    op: MirBinOp::Sub,
                    lhs: Box::new(MirValue::Int("0".to_string())),
                    rhs: Box::new(rv),
                }
            }
        }
        Expr::Binary { op, left, right, .. } => MirValue::Binary {
            op: lower_binop(op),
            lhs: Box::new(lower_pure_expr(left, ctx, scope, depth)),
            rhs: Box::new(lower_pure_expr(right, ctx, scope, depth)),
        },
        _ => MirValue::Local("expr".to_string()),
    }
}

fn lower_expr_cfg(
    expr: &Expr,
    ctx: &LowerCtx<'_>,
    scope: &mut FnScope,
    cfg: &mut CfgBuilder,
    depth: usize,
    dst_hint: Option<String>,
    expected_ty: Option<&MirType>,
) -> MirValue {
    match expr {
        Expr::Ident(n, _) => {
            if let Some(v) = scope.subst.get(n) {
                return v.clone();
            }
            if !scope.shadowed.contains(n) && depth < MAX_CONST_DEPTH {
                if let Some((ce, cty)) = ctx.consts.get(n).cloned() {
                    let mut const_scope = FnScope {
                        local_types: HashMap::new(),
                        record_vars: HashMap::new(),
                        subst: HashMap::new(),
                        shadowed: HashSet::new(),
                    };
                    return lower_expr_cfg(
                        &ce,
                        ctx,
                        &mut const_scope,
                        cfg,
                        depth + 1,
                        dst_hint,
                        Some(&cty),
                    );
                }
                if let Some(re) = ctx.roles.get(n).cloned() {
                    return lower_expr_cfg(&re, ctx, scope, cfg, depth + 1, dst_hint, expected_ty);
                }
            }
            MirValue::Local(n.clone())
        }
        Expr::Caller(_) => MirValue::Caller,
        Expr::Owner(_) => {
            if ctx.has_owner_param {
                MirValue::Local("owner".to_string())
            } else {
                MirValue::Owner
            }
        }
        Expr::Bool(b, _) => MirValue::Bool(*b),
        Expr::Int(v, _) | Expr::Decimal(v, _) | Expr::Hex(v, _) => MirValue::Int(v.clone()),
        Expr::Str(s, _) => MirValue::Str(s.clone()),
        Expr::Old(inner, _) => lower_expr_cfg(inner, ctx, scope, cfg, depth, dst_hint, expected_ty),
        Expr::Not(inner, _) => {
            let v = lower_expr_cfg(inner, ctx, scope, cfg, depth, None, Some(&MirType::Bool));
            MirValue::Not(Box::new(v))
        }
        Expr::FieldAccess { base, field, .. } => {
            if let Expr::Ident(ename, _) = base.as_ref() {
                if !scope.shadowed.contains(ename) {
                    if let Some(variants) = ctx.enums.get(ename) {
                        if let Some(&idx) = variants.get(field) {
                            return MirValue::Int(idx.to_string());
                        }
                    }
                }
            }
            let lowered_base = lower_expr_cfg(base, ctx, scope, cfg, depth, None, None);
            let base_name = match lowered_base {
                MirValue::Local(n) => n,
                MirValue::Field { base: b, field: f } => format!("{b}.{f}"),
                other => {
                    let tmp = cfg.fresh_tmp();
                    if let Some(bt) = infer_value_mir_type(&other, ctx, scope) {
                        if let MirType::Record(ref r) = bt {
                            scope.record_vars.insert(tmp.clone(), r.clone());
                        }
                        scope.local_types.insert(tmp.clone(), bt);
                    }
                    cfg.push_stmt(MirStmt::Assign {
                        target: MirValue::Local(tmp.clone()),
                        value: other,
                    });
                    tmp
                }
            };
            MirValue::Field {
                base: base_name,
                field: field.clone(),
            }
        }
        Expr::Index { base, index, .. } => {
            let b = lower_expr_cfg(base, ctx, scope, cfg, depth, None, None);
            let idx = lower_expr_cfg(index, ctx, scope, cfg, depth, None, None);
            MirValue::Index {
                base: Box::new(b),
                index: Box::new(idx),
            }
        }
        Expr::DictLiteral { entries, .. } => MirValue::MapLiteral(
            entries
                .iter()
                .map(|(k, v)| {
                    (
                        lower_expr_cfg(k, ctx, scope, cfg, depth, None, None),
                        lower_expr_cfg(v, ctx, scope, cfg, depth, None, None),
                    )
                })
                .collect(),
        ),
        Expr::Binary { op: BinOp::Sub, left, right, .. }
            if matches!(left.as_ref(), Expr::Int(v, _) if v == "0") =>
        {
            let target_ty = expected_ty
                .cloned()
                .or_else(|| infer_expr_mir_type(right, ctx, scope).map(to_signed_if_unsigned))
                .unwrap_or(MirType::Int(128));
            let rv = lower_expr_cfg(right, ctx, scope, cfg, depth, None, Some(&target_ty));
            if let MirValue::Int(v) = rv {
                let (digits, suffix) = zork_ir::mir::split_int_suffix(&v);
                if digits == "0" {
                    MirValue::Int(suffix.map_or_else(|| "0".to_string(), |suf| format!("0{suf}")))
                } else if let Some(rest) = v.strip_prefix('-') {
                    MirValue::Int(rest.to_string())
                } else {
                    MirValue::Int(format!("-{v}"))
                }
            } else {
                let dst = dst_hint.unwrap_or_else(|| cfg.fresh_tmp());
                scope.local_types.insert(dst.clone(), target_ty.clone());
                cfg.push_stmt(MirStmt::CheckedBinOp {
                    dst: dst.clone(),
                    op: MirBinOp::Sub,
                    lhs: MirValue::Int("0".to_string()),
                    rhs: rv,
                    ty: target_ty,
                });
                MirValue::Local(dst)
            }
        }
        Expr::Binary { op, left, right, .. } => {
            let is_cmp_or_logic = matches!(
                op,
                BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq
                    | BinOp::And
                    | BinOp::Or
            );
            let operand_hint = if is_cmp_or_logic {
                if matches!(op, BinOp::And | BinOp::Or) {
                    Some(MirType::Bool)
                } else {
                    combine_numeric_types(
                        infer_expr_mir_type(left, ctx, scope),
                        infer_expr_mir_type(right, ctx, scope),
                    )
                }
            } else {
                combine_numeric_types(
                    infer_expr_mir_type(left, ctx, scope),
                    infer_expr_mir_type(right, ctx, scope),
                )
                .or_else(|| expected_ty.cloned())
            };
            let op_ty = if is_cmp_or_logic {
                MirType::Bool
            } else {
                operand_hint.clone().unwrap_or(MirType::Uint(128))
            };
            let lhs = lower_expr_cfg(left, ctx, scope, cfg, depth, None, operand_hint.as_ref());
            let rhs = lower_expr_cfg(right, ctx, scope, cfg, depth, None, operand_hint.as_ref());
            let dst = dst_hint.unwrap_or_else(|| cfg.fresh_tmp());
            scope.local_types.insert(dst.clone(), op_ty.clone());
            cfg.push_stmt(MirStmt::CheckedBinOp {
                dst: dst.clone(),
                op: lower_binop(op),
                lhs,
                rhs,
                ty: op_ty,
            });
            MirValue::Local(dst)
        }
        Expr::Call { name, args, .. } => {
            if depth < MAX_INLINE_DEPTH {
                if let Some(helper) = ctx.helpers.get(name).copied() {
                    return inline_helper_call(helper, args, ctx, scope, cfg, depth, dst_hint);
                }
            }
            let lowered_args = args
                .iter()
                .map(|a| lower_expr_cfg(a, ctx, scope, cfg, depth, None, None))
                .collect();
            cfg.push_stmt(MirStmt::ExternalCall {
                target: name.clone(),
                args: lowered_args,
            });
            MirValue::Int("0".to_string())
        }
    }
}

fn helper_has_control_flow(stmts: &[Stmt]) -> bool {
    for (idx, s) in stmts.iter().enumerate() {
        match s {
            Stmt::If { .. } | Stmt::For { .. } | Stmt::Fail { .. } => return true,
            Stmt::Return { .. } if idx + 1 < stmts.len() => return true,
            _ => {}
        }
    }
    false
}

fn inline_helper_call(
    helper: &HelperDecl,
    args: &[Expr],
    ctx: &LowerCtx<'_>,
    caller_scope: &mut FnScope,
    cfg: &mut CfgBuilder,
    depth: usize,
    dst_hint: Option<String>,
) -> MirValue {
    let lowered_args: Vec<(MirValue, MirType)> = helper
        .params
        .iter()
        .zip(args)
        .map(|(p, a)| {
            let pty = lower_type_with_enums(&p.ty, ctx.enum_names);
            let val = lower_expr_cfg(a, ctx, caller_scope, cfg, depth + 1, None, Some(&pty));
            (val, pty)
        })
        .collect();

    let id = cfg.inline_counter;
    cfg.inline_counter += 1;

    let mut h_scope = FnScope {
        local_types: HashMap::new(),
        record_vars: caller_scope.record_vars.clone(),
        subst: HashMap::new(),
        shadowed: HashSet::new(),
    };

    for (p, (arg_val, pty)) in helper.params.iter().zip(lowered_args) {
        h_scope.shadowed.insert(p.name.clone());
        h_scope.local_types.insert(p.name.clone(), pty.clone());
        if let MirValue::Local(ref real_name) = arg_val {
            if let MirType::Record(ref rec_ty) = pty {
                h_scope.record_vars.insert(p.name.clone(), rec_ty.clone());
                h_scope.record_vars.insert(real_name.clone(), rec_ty.clone());
            }
            if let Some(real_ty) = caller_scope.local_types.get(real_name) {
                h_scope.local_types.insert(p.name.clone(), real_ty.clone());
            }
        } else if let MirType::Record(ref rec_ty) = pty {
            h_scope.record_vars.insert(p.name.clone(), rec_ty.clone());
        }
        h_scope.subst.insert(p.name.clone(), arg_val);
    }

    let helper_ret_ty = helper
        .ret_ty
        .as_ref()
        .map(|t| lower_type_with_enums(t, ctx.enum_names));

    if !helper_has_control_flow(&helper.body) {
        let mut ret_val = MirValue::Int("0".to_string());
        for stmt in &helper.body {
            match stmt {
                Stmt::Let { name: lname, value, .. } => {
                    let renamed = format!("__tmp_h{id}_{lname}");
                    let val_ty = infer_expr_mir_type(value, ctx, &h_scope);
                    let v = lower_expr_cfg(
                        value,
                        ctx,
                        &mut h_scope,
                        cfg,
                        depth + 1,
                        Some(renamed.clone()),
                        val_ty.as_ref(),
                    );
                    if v != MirValue::Local(renamed.clone()) {
                        push_assign_cfg(cfg, MirValue::Local(renamed.clone()), v);
                    }
                    if let Some(vt) = val_ty {
                        if let MirType::Record(ref r) = vt {
                            h_scope.record_vars.insert(renamed.clone(), r.clone());
                        }
                        h_scope.local_types.insert(renamed.clone(), vt);
                    }
                    h_scope.shadowed.insert(lname.clone());
                    h_scope.subst.insert(lname.clone(), MirValue::Local(renamed));
                }
                Stmt::Return { value: Some(v), .. } => {
                    let ret_dst = dst_hint.unwrap_or_else(|| format!("__tmp_h{id}_ret"));
                    ret_val = lower_expr_cfg(
                        v,
                        ctx,
                        &mut h_scope,
                        cfg,
                        depth + 1,
                        Some(ret_dst),
                        helper_ret_ty.as_ref(),
                    );
                    break;
                }
                Stmt::Return { value: None, .. } => break,
                other => {
                    lower_stmt_cfg(
                        other,
                        ctx,
                        &mut h_scope,
                        cfg,
                        depth + 1,
                        &[],
                        helper_ret_ty.as_ref(),
                        None,
                    );
                }
            }
        }
        return ret_val;
    }

    let ret_var = dst_hint.unwrap_or_else(|| format!("__tmp_h{id}_ret"));
    if let Some(ref rt) = helper_ret_ty {
        caller_scope.local_types.insert(ret_var.clone(), rt.clone());
    }
    let exit_bb = cfg.alloc_block();
    for stmt in &helper.body {
        lower_stmt_cfg(
            stmt,
            ctx,
            &mut h_scope,
            cfg,
            depth + 1,
            &[],
            helper_ret_ty.as_ref(),
            Some((&ret_var, exit_bb)),
        );
    }
    if !cfg.terminated {
        cfg.terminate(MirTerminator::Jump(exit_bb));
    }
    cfg.switch_to(exit_bb);
    MirValue::Local(ret_var)
}

#[allow(clippy::too_many_arguments)]
fn lower_stmt_cfg(
    stmt: &Stmt,
    ctx: &LowerCtx<'_>,
    scope: &mut FnScope,
    cfg: &mut CfgBuilder,
    depth: usize,
    action_emits: &[EmitClause],
    ret_ty: Option<&MirType>,
    inline_exit: Option<(&str, usize)>,
) {
    if cfg.terminated {
        return;
    }
    match stmt {
        Stmt::Let { name, value, .. } => {
            let inferred = infer_expr_mir_type(value, ctx, scope);
            let target_name = if inline_exit.is_some() {
                let renamed = format!("__tmp_h{}_{name}", cfg.inline_counter);
                scope.subst.insert(name.clone(), MirValue::Local(renamed.clone()));
                renamed
            } else {
                name.clone()
            };
            let v = lower_expr_cfg(
                value,
                ctx,
                scope,
                cfg,
                depth,
                Some(target_name.clone()),
                inferred.as_ref(),
            );
            if v != MirValue::Local(target_name.clone()) {
                push_assign_cfg(cfg, MirValue::Local(target_name.clone()), v.clone());
            }
            if let Some(ty) = inferred.or_else(|| infer_value_mir_type(&v, ctx, scope)) {
                if let MirType::Record(ref r) = ty {
                    scope.record_vars.insert(target_name.clone(), r.clone());
                }
                scope.local_types.insert(target_name, ty);
            }
            scope.shadowed.insert(name.clone());
        }
        Stmt::Assign { target, value, .. } => {
            let target_ty = infer_expr_mir_type(target, ctx, scope);
            let t = lower_expr_cfg(target, ctx, scope, cfg, depth, None, None);
            let expected = target_ty.or_else(|| infer_value_mir_type(&t, ctx, scope));
            let v = lower_expr_cfg(value, ctx, scope, cfg, depth, None, expected.as_ref());
            push_assign_cfg(cfg, t, v);
        }
        Stmt::Transfer { amount, from, to, .. } => {
            let from_v = lower_resource_target(from, ctx, scope, cfg, depth);
            let to_v = lower_resource_target(to, ctx, scope, cfg, depth);
            let expected = infer_value_mir_type(&from_v, ctx, scope)
                .or_else(|| infer_value_mir_type(&to_v, ctx, scope));
            let amt = lower_expr_cfg(amount, ctx, scope, cfg, depth, None, expected.as_ref());
            cfg.push_stmt(MirStmt::Transfer {
                amount: amt,
                from: from_v,
                to: to_v,
            });
        }
        Stmt::Mint { amount, to, .. } => {
            let to_v = lower_resource_target(to, ctx, scope, cfg, depth);
            let expected = infer_value_mir_type(&to_v, ctx, scope);
            let amt = lower_expr_cfg(amount, ctx, scope, cfg, depth, None, expected.as_ref());
            cfg.push_stmt(MirStmt::Mint {
                amount: amt,
                to: to_v,
            });
        }
        Stmt::Burn { amount, from, .. } => {
            let from_v = lower_resource_target(from, ctx, scope, cfg, depth);
            let expected = infer_value_mir_type(&from_v, ctx, scope);
            let amt = lower_expr_cfg(amount, ctx, scope, cfg, depth, None, expected.as_ref());
            cfg.push_stmt(MirStmt::Burn {
                amount: amt,
                from: from_v,
            });
        }
        Stmt::Create { type_name, .. } => {
            cfg.push_stmt(MirStmt::Create {
                type_name: type_name.clone(),
            });
        }
        Stmt::Destroy { target, .. } => {
            let t = lower_expr_cfg(target, ctx, scope, cfg, depth, None, None);
            cfg.push_stmt(MirStmt::Destroy { target: t });
        }
        Stmt::Call { target, args, .. } => {
            let lowered_args = args
                .iter()
                .map(|a| lower_expr_cfg(a, ctx, scope, cfg, depth, None, None))
                .collect();
            cfg.push_stmt(MirStmt::ExternalCall {
                target: target.clone(),
                args: lowered_args,
            });
        }
        Stmt::Fail { reason, .. } => {
            let reason_str = match reason {
                Expr::Str(s, _) => s.clone(),
                other => crate::fmt_expr(other),
            };
            cfg.terminate(MirTerminator::Revert(reason_str));
        }
        Stmt::Return { value, .. } => {
            let val = value
                .as_ref()
                .map(|v| lower_expr_cfg(v, ctx, scope, cfg, depth, None, ret_ty));
            if let Some((ret_var, exit_bb)) = inline_exit {
                if let Some(rv) = val {
                    push_assign_cfg(cfg, MirValue::Local(ret_var.to_string()), rv);
                }
                cfg.terminate(MirTerminator::Jump(exit_bb));
            } else {
                emit_action_emits(action_emits, ctx, scope, cfg);
                cfg.terminate(MirTerminator::Return(val));
            }
        }
        Stmt::Expr { expr, .. } => {
            let _ = lower_expr_cfg(expr, ctx, scope, cfg, depth, None, None);
        }
        Stmt::If { cond, then_body, else_body, .. } => {
            let cond_v = lower_expr_cfg(cond, ctx, scope, cfg, depth, None, Some(&MirType::Bool));
            let then_bb = cfg.alloc_block();
            let else_bb = cfg.alloc_block();
            cfg.terminate(MirTerminator::Branch {
                cond: cond_v,
                then_bb,
                else_bb,
            });

            if else_body.is_empty() {
                cfg.switch_to(then_bb);
                let mut then_scope = scope.clone();
                for s in then_body {
                    lower_stmt_cfg(
                        s,
                        ctx,
                        &mut then_scope,
                        cfg,
                        depth,
                        action_emits,
                        ret_ty,
                        inline_exit,
                    );
                }
                if !cfg.terminated {
                    cfg.terminate(MirTerminator::Jump(else_bb));
                }
                cfg.switch_to(else_bb);
            } else {
                cfg.switch_to(then_bb);
                let mut then_scope = scope.clone();
                for s in then_body {
                    lower_stmt_cfg(
                        s,
                        ctx,
                        &mut then_scope,
                        cfg,
                        depth,
                        action_emits,
                        ret_ty,
                        inline_exit,
                    );
                }
                let then_end_bb = cfg.current_bb;
                let then_open = !cfg.terminated;

                cfg.switch_to(else_bb);
                let mut else_scope = scope.clone();
                for s in else_body {
                    lower_stmt_cfg(
                        s,
                        ctx,
                        &mut else_scope,
                        cfg,
                        depth,
                        action_emits,
                        ret_ty,
                        inline_exit,
                    );
                }
                let else_end_bb = cfg.current_bb;
                let else_open = !cfg.terminated;

                if then_open || else_open {
                    let merge_bb = cfg.alloc_block();
                    if then_open {
                        cfg.blocks[then_end_bb].terminator = MirTerminator::Jump(merge_bb);
                    }
                    if else_open {
                        cfg.blocks[else_end_bb].terminator = MirTerminator::Jump(merge_bb);
                    }
                    cfg.switch_to(merge_bb);
                } else {
                    cfg.terminated = true;
                }
            }
        }
        Stmt::For { var, iter, body, .. } => {
            let iter_ty = infer_expr_mir_type(iter, ctx, scope);
            let (bound_len, elem_ty_opt, iter_val_opt) = match iter_ty {
                Some(MirType::Array { elem, len }) if len <= 64 => {
                    let iv = lower_expr_cfg(iter, ctx, scope, cfg, depth, None, None);
                    (len, Some(*elem), Some(iv))
                }
                _ => {
                    let iv = lower_expr_cfg(iter, ctx, scope, cfg, depth, None, Some(&MirType::Uint(64)));
                    let bound = match iv {
                        MirValue::Int(ref s) => zork_ir::mir::split_int_suffix(s).0.parse::<u64>().ok().filter(|&n| n <= 64).unwrap_or(0),
                        _ => 0,
                    };
                    (bound, Some(MirType::Uint(64)), None)
                }
            };

            let idx_var = cfg.fresh_tmp();
            let cond_var = cfg.fresh_tmp();
            scope.local_types.insert(idx_var.clone(), MirType::Uint(64));
            scope.local_types.insert(cond_var.clone(), MirType::Bool);

            cfg.push_stmt(MirStmt::Assign {
                target: MirValue::Local(idx_var.clone()),
                value: MirValue::Int("0".to_string()),
            });

            let header_bb = cfg.alloc_block();
            let body_bb = cfg.alloc_block();
            let latch_bb = cfg.alloc_block();
            let exit_bb = cfg.alloc_block();
            cfg.terminate(MirTerminator::Jump(header_bb));

            // header_bb: cond = idx < bound_len
            cfg.switch_to(header_bb);
            cfg.push_stmt(MirStmt::CheckedBinOp {
                dst: cond_var.clone(),
                op: MirBinOp::Lt,
                lhs: MirValue::Local(idx_var.clone()),
                rhs: MirValue::Int(bound_len.to_string()),
                ty: MirType::Bool,
            });
            cfg.terminate(MirTerminator::Branch {
                cond: MirValue::Local(cond_var),
                then_bb: body_bb,
                else_bb: exit_bb,
            });

            // body_bb
            cfg.switch_to(body_bb);
            let mut loop_scope = scope.clone();
            loop_scope.shadowed.insert(var.clone());
            if let Some(ref et) = elem_ty_opt {
                if let MirType::Record(ref r) = et {
                    loop_scope.record_vars.insert(var.clone(), r.clone());
                }
                loop_scope.local_types.insert(var.clone(), et.clone());
            }
            if let Some(iter_v) = iter_val_opt {
                cfg.push_stmt(MirStmt::Assign {
                    target: MirValue::Local(var.clone()),
                    value: MirValue::Index {
                        base: Box::new(iter_v),
                        index: Box::new(MirValue::Local(idx_var.clone())),
                    },
                });
            } else {
                cfg.push_stmt(MirStmt::Assign {
                    target: MirValue::Local(var.clone()),
                    value: MirValue::Local(idx_var.clone()),
                });
            }
            for s in body {
                lower_stmt_cfg(
                    s,
                    ctx,
                    &mut loop_scope,
                    cfg,
                    depth,
                    action_emits,
                    ret_ty,
                    inline_exit,
                );
            }
            if !cfg.terminated {
                cfg.terminate(MirTerminator::Jump(latch_bb));
            }

            // latch_bb: idx = idx + 1; jump header_bb
            cfg.switch_to(latch_bb);
            cfg.push_stmt(MirStmt::CheckedBinOp {
                dst: idx_var.clone(),
                op: MirBinOp::Add,
                lhs: MirValue::Local(idx_var),
                rhs: MirValue::Int("1".to_string()),
                ty: MirType::Uint(64),
            });
            cfg.terminate(MirTerminator::Jump(header_bb));

            cfg.switch_to(exit_bb);
        }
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

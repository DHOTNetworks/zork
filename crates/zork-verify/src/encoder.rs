//! Symbolic execution and SMT-LIB2 query generation (`QF_LIA` and `QF_AUFLIA`).

use std::collections::{BTreeMap, BTreeSet};

use zork_ir::{ZirAction, ZirInstr, ZirModule, ZirParam};

use crate::expr::{
    as_dotted_name, collect_free_index_idents, is_smt_int_const, is_smt_nonzero_int_const,
    parse_expr, parse_smt_int_const, pow2_decimal, split_index_chain, BinOp, ExprAst, UnaryOp,
};
use crate::model::{parse_type_str_to_kind, ContractModel, StateVar, ValueKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeMode {
    Invariant,
    Precondition,
    Effect,
}

#[derive(Debug, Clone)]
pub struct SymState {
    pub state_exprs: BTreeMap<String, String>,
    pub locals: BTreeMap<String, (String, ValueKind)>,
    pub param_records: BTreeMap<String, (String, Option<String>)>,
    pub scalar_params: BTreeMap<String, (String, ValueKind)>,
}

impl SymState {
    pub fn from_model_vars(model: &ContractModel, prefix: Option<&str>) -> Self {
        let mut state_exprs = BTreeMap::new();
        for sv in &model.state_vars {
            let sym = match prefix {
                Some(p) => format!("{p}_{}", sv.sym),
                None => sv.sym.clone(),
            };
            state_exprs.insert(sv.sym.clone(), sym);
        }
        SymState {
            state_exprs,
            locals: BTreeMap::new(),
            param_records: BTreeMap::new(),
            scalar_params: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScopeIds {
    pub inst_ids: BTreeMap<String, BTreeSet<String>>,
    pub coll_keys: BTreeMap<String, BTreeSet<String>>,
    pub nested_coll_keys: BTreeMap<String, BTreeSet<Vec<String>>>,
}

impl ScopeIds {
    pub fn add_from_state(&mut self, state: &SymState) {
        for (rec_ty, inst_opt) in state.param_records.values() {
            if let Some(inst) = inst_opt {
                self.inst_ids
                    .entry(rec_ty.clone())
                    .or_default()
                    .insert(inst.clone());
            }
        }
    }

    pub fn merge_from(&mut self, other: &ScopeIds) {
        for (k, vs) in &other.inst_ids {
            self.inst_ids
                .entry(k.clone())
                .or_default()
                .extend(vs.iter().cloned());
        }
        for (k, vs) in &other.coll_keys {
            self.coll_keys
                .entry(k.clone())
                .or_default()
                .extend(vs.iter().cloned());
        }
        for (k, vs) in &other.nested_coll_keys {
            self.nested_coll_keys
                .entry(k.clone())
                .or_default()
                .extend(vs.iter().cloned());
        }
    }
}

pub struct SmtBuilder {
    pub out: String,
    fresh_counter: usize,
    str_intern: BTreeMap<String, usize>,
    caller_sym: Option<String>,
    owner_sym: Option<String>,
    timestamp_sym: Option<String>,
    pub scope: ScopeIds,
    coll_expr_origins: BTreeMap<String, (String, Vec<String>)>,
}

pub type SavedEnv = (
    Option<String>,
    Option<String>,
    Option<String>,
    BTreeMap<String, usize>,
);

impl SmtBuilder {
    pub fn save_env(&self) -> SavedEnv {
        (
            self.caller_sym.clone(),
            self.owner_sym.clone(),
            self.timestamp_sym.clone(),
            self.str_intern.clone(),
        )
    }

    pub fn restore_env(&mut self, env: SavedEnv) {
        self.caller_sym = env.0;
        self.owner_sym = env.1;
        self.timestamp_sym = env.2;
        self.str_intern = env.3;
    }

    pub fn new() -> Self {
        SmtBuilder {
            out: String::new(),
            fresh_counter: 0,
            str_intern: BTreeMap::new(),
            caller_sym: None,
            owner_sym: None,
            timestamp_sym: None,
            scope: ScopeIds::default(),
            coll_expr_origins: BTreeMap::new(),
        }
    }

    pub fn fresh_name(&mut self, prefix: &str) -> String {
        let id = self.fresh_counter;
        self.fresh_counter += 1;
        format!("{prefix}_{id}")
    }

    pub fn intern_str(&mut self, s: &str) -> String {
        let next_id = self.str_intern.len() + 1;
        let id = *self.str_intern.entry(s.to_string()).or_insert(next_id);
        id.to_string()
    }

    pub fn emit_decl_with_bounds(&mut self, sym: &str, kind: &ValueKind, is_multi: bool) {
        if !is_multi {
            let sort = kind.smt_sort();
            self.out.push_str(&format!("(declare-const {sym} {sort})\n"));
            self.emit_expr_domain_bounds(sym, kind);
        } else {
            let elem_sort = kind.smt_sort();
            self.out
                .push_str(&format!("(declare-const {sym} (Array Int {elem_sort}))\n"));
        }
    }

    pub fn emit_expr_domain_bounds(&mut self, expr: &str, kind: &ValueKind) {
        match kind {
            ValueKind::Unsigned {
                bits,
                enum_variants,
            } => {
                self.out.push_str(&format!("(assert (>= {expr} 0))\n"));
                if let Some(n) = enum_variants {
                    self.out.push_str(&format!("(assert (< {expr} {n}))\n"));
                } else if let Some(b) = bits {
                    self.out
                        .push_str(&format!("(assert (< {expr} {}))\n", pow2_decimal(*b)));
                }
            }
            ValueKind::Signed { bits: Some(b) } => {
                let half = pow2_decimal(b - 1);
                self.out
                    .push_str(&format!("(assert (>= {expr} (- {half})))\n"));
                self.out.push_str(&format!("(assert (< {expr} {half}))\n"));
            }
            _ => {}
        }
    }

    pub fn emit_scope_domain_bounds(
        &mut self,
        model: &ContractModel,
        state: &SymState,
        scope: &ScopeIds,
    ) {
        for sv in &model.state_vars {
            let Some(arr_expr) = state.state_exprs.get(&sv.sym).cloned() else {
                continue;
            };
            if sv.is_multi_instance {
                let ids: Vec<String> = scope
                    .inst_ids
                    .get(&sv.record_name)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                for id in ids {
                    let elem = format!("(select {arr_expr} {id})");
                    if !sv.kind.is_collection() {
                        self.emit_expr_domain_bounds(&elem, &sv.kind);
                    } else {
                        if let Some(keys) = scope.coll_keys.get(&sv.sym) {
                            for k in keys {
                                let inner_elem = format!("(select {elem} {k})");
                                self.emit_collection_leaf_bounds(&inner_elem, &sv.kind);
                            }
                        }
                        if let Some(paths) = scope.nested_coll_keys.get(&sv.sym) {
                            for path in paths {
                                self.emit_collection_path_bounds(&elem, &sv.kind, path);
                            }
                        }
                    }
                }
            } else if sv.kind.is_collection() {
                if let Some(keys) = scope.coll_keys.get(&sv.sym) {
                    for k in keys {
                        let elem = format!("(select {arr_expr} {k})");
                        self.emit_collection_leaf_bounds(&elem, &sv.kind);
                    }
                }
                if let Some(paths) = scope.nested_coll_keys.get(&sv.sym) {
                    for path in paths {
                        self.emit_collection_path_bounds(&arr_expr, &sv.kind, path);
                    }
                }
            }
        }
    }

    fn emit_collection_leaf_bounds(&mut self, elem_expr: &str, kind: &ValueKind) {
        if let ValueKind::Array { elem, .. } | ValueKind::Map { val: elem } = kind {
            if !elem.is_collection() {
                self.emit_expr_domain_bounds(elem_expr, elem);
            }
        }
    }

    fn emit_collection_path_bounds(&mut self, root_expr: &str, kind: &ValueKind, path: &[String]) {
        let mut cur_expr = root_expr.to_string();
        let mut cur_kind = kind;
        for k in path {
            cur_expr = format!("(select {cur_expr} {k})");
            cur_kind = match cur_kind {
                ValueKind::Array { elem, .. } | ValueKind::Map { val: elem } => elem,
                _ => return,
            };
        }
        if !cur_kind.is_collection() {
            self.emit_expr_domain_bounds(&cur_expr, cur_kind);
        }
    }

    pub fn fresh_unconstrained(&mut self, prefix: &str, kind: &ValueKind, is_multi: bool) -> String {
        let sym = self.fresh_name(prefix);
        self.emit_decl_with_bounds(&sym, kind, is_multi);
        sym
    }

    pub fn emit_state_decls(&mut self, model: &ContractModel, state: &SymState) {
        for sv in &model.state_vars {
            if let Some(sym) = state.state_exprs.get(&sv.sym) {
                self.emit_decl_with_bounds(sym, &sv.kind, sv.is_multi_instance);
            }
        }
    }

    fn env_caller(&mut self) -> String {
        if let Some(s) = &self.caller_sym {
            return s.clone();
        }
        let s = self.fresh_name("__env_caller");
        self.emit_decl_with_bounds(
            &s,
            &ValueKind::Unsigned {
                bits: None,
                enum_variants: None,
            },
            false,
        );
        self.caller_sym = Some(s.clone());
        s
    }

    fn env_owner(&mut self) -> String {
        if let Some(s) = &self.owner_sym {
            return s.clone();
        }
        let s = self.fresh_name("__env_owner");
        self.emit_decl_with_bounds(
            &s,
            &ValueKind::Unsigned {
                bits: None,
                enum_variants: None,
            },
            false,
        );
        self.owner_sym = Some(s.clone());
        s
    }

    fn env_timestamp(&mut self) -> String {
        if let Some(s) = &self.timestamp_sym {
            return s.clone();
        }
        let s = self.fresh_name("__env_ts");
        self.emit_decl_with_bounds(
            &s,
            &ValueKind::Unsigned {
                bits: Some(64),
                enum_variants: None,
            },
            false,
        );
        self.timestamp_sym = Some(s.clone());
        s
    }

    pub fn bind_params(
        &mut self,
        params: &[ZirParam],
        model: &ContractModel,
        state: &mut SymState,
        prefix: &str,
    ) {
        for p in params {
            if let Some(kind) = parse_type_str_to_kind(&p.ty, &model.enum_sizes) {
                let sym = self.fresh_name(&format!("{prefix}_{}", p.name));
                self.emit_decl_with_bounds(&sym, &kind, false);
                state.scalar_params.insert(p.name.clone(), (sym, kind));
            } else if model.records.contains_key(&p.ty) {
                if model.multi_instance_records.contains(&p.ty) {
                    let inst = self.fresh_name(&format!("{prefix}_inst_{}", p.name));
                    self.out.push_str(&format!("(declare-const {inst} Int)\n"));
                    self.scope
                        .inst_ids
                        .entry(p.ty.clone())
                        .or_default()
                        .insert(inst.clone());
                    state
                        .param_records
                        .insert(p.name.clone(), (p.ty.clone(), Some(inst)));
                } else {
                    state
                        .param_records
                        .insert(p.name.clone(), (p.ty.clone(), None));
                }
            }
        }
    }

    fn emit_guarded(&mut self, guards: &mut Vec<String>, path_cond: Option<&str>, cond: String) {
        let g = match path_cond {
            Some(pc) => format!("(=> {pc} {cond})"),
            None => cond,
        };
        guards.push(g);
    }

    fn record_collection_key(
        &mut self,
        base_ast: &ExprAst,
        base_smt: &str,
        idx_smt: &str,
        sel_smt: &str,
        val_kind: &ValueKind,
        model: &ContractModel,
    ) {
        if let Some((sym, mut path)) = self.coll_expr_origins.get(base_smt).cloned() {
            path.push(idx_smt.to_string());
            if !val_kind.is_collection() {
                self.scope
                    .nested_coll_keys
                    .entry(sym.clone())
                    .or_default()
                    .insert(path.clone());
            }
            self.coll_expr_origins
                .insert(sel_smt.to_string(), (sym, path));
            return;
        }
        if let Some(dotted) = as_dotted_name(base_ast) {
            if let Some(sym) = model.alias_to_sym.get(&dotted) {
                self.scope
                    .coll_keys
                    .entry(sym.clone())
                    .or_default()
                    .insert(idx_smt.to_string());
                self.coll_expr_origins
                    .insert(sel_smt.to_string(), (sym.clone(), vec![idx_smt.to_string()]));
                return;
            }
            if let Some((_, field)) = dotted.split_once('.') {
                for sv in &model.state_vars {
                    if sv.field_name == field && sv.kind.is_collection() {
                        self.scope
                            .coll_keys
                            .entry(sv.sym.clone())
                            .or_default()
                            .insert(idx_smt.to_string());
                        self.coll_expr_origins.insert(
                            sel_smt.to_string(),
                            (sv.sym.clone(), vec![idx_smt.to_string()]),
                        );
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encode_expr(
        &mut self,
        ast: &ExprAst,
        model: &ContractModel,
        state: &SymState,
        pre_state: Option<&SymState>,
        mode: EncodeMode,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
    ) -> Option<(String, ValueKind)> {
        let default_uint = ValueKind::Unsigned {
            bits: None,
            enum_variants: None,
        };
        match ast {
            ExprAst::Int(n) => Some((n.clone(), default_uint)),
            ExprAst::Bool(b) => Some((b.to_string(), ValueKind::Bool)),
            ExprAst::Str(s) => Some((self.intern_str(s), default_uint)),
            ExprAst::Old(inner) => {
                let pre = pre_state?;
                self.encode_expr(inner, model, pre, None, mode, guards, path_cond)
            }
            ExprAst::Ident(name) => {
                if let Some((sym, kind)) = state.locals.get(name) {
                    return Some((sym.clone(), kind.clone()));
                }
                if let Some((sym, kind)) = state.scalar_params.get(name) {
                    return Some((sym.clone(), kind.clone()));
                }
                if let Some((_, Some(inst))) = state.param_records.get(name) {
                    return Some((inst.clone(), default_uint));
                }
                if name == "caller" {
                    return Some((self.env_caller(), default_uint));
                }
                if name == "owner" {
                    return Some((self.env_owner(), default_uint));
                }
                if name == "timestamp" {
                    return Some((
                        self.env_timestamp(),
                        ValueKind::Unsigned {
                            bits: Some(64),
                            enum_variants: None,
                        },
                    ));
                }
                if let Some((val_expr, kind)) = model.consts.get(name) {
                    let parsed = parse_expr(val_expr)?;
                    let (smt, _) =
                        self.encode_expr(&parsed, model, state, pre_state, mode, guards, path_cond)?;
                    return Some((smt, kind.clone()));
                }
                if let Some(role_target) = model.roles.get(name) {
                    let parsed = parse_expr(role_target)?;
                    return self.encode_expr(
                        &parsed, model, state, pre_state, mode, guards, path_cond,
                    );
                }
                if let Some(sym) = model.alias_to_sym.get(name) {
                    let sv = model.state_var_map.get(sym)?;
                    let expr = state.state_exprs.get(sym)?;
                    if sv.is_multi_instance {
                        return None;
                    }
                    return Some((expr.clone(), sv.kind.clone()));
                }
                None
            }
            ExprAst::FieldAccess { base, field } => {
                if let ExprAst::Ident(ename) = base.as_ref() {
                    if !state.locals.contains_key(ename)
                        && !state.scalar_params.contains_key(ename)
                        && !state.param_records.contains_key(ename)
                    {
                        if let Some(&idx) = model.enum_variants.get(&(ename.clone(), field.clone()))
                        {
                            return Some((
                                idx.to_string(),
                                ValueKind::Unsigned {
                                    bits: Some(8),
                                    enum_variants: model.enum_sizes.get(ename).copied(),
                                },
                            ));
                        }
                    }
                    if let Some((rec_ty, inst_opt)) = state.param_records.get(ename) {
                        let sym = format!("{}_{}", rec_ty.to_lowercase(), field);
                        let sv = model.state_var_map.get(&sym)?;
                        let expr = state.state_exprs.get(&sym)?;
                        return match inst_opt {
                            Some(inst) => Some((format!("(select {expr} {inst})"), sv.kind.clone())),
                            None => Some((expr.clone(), sv.kind.clone())),
                        };
                    }
                }
                let dotted = as_dotted_name(ast)?;
                let sym = model.alias_to_sym.get(&dotted)?;
                let sv = model.state_var_map.get(sym)?;
                let expr = state.state_exprs.get(sym)?;
                if sv.is_multi_instance {
                    return None;
                }
                Some((expr.clone(), sv.kind.clone()))
            }
            ExprAst::Index { base, index } => {
                let (base_smt, base_kind) =
                    self.encode_expr(base, model, state, pre_state, mode, guards, path_cond)?;
                let (idx_smt, _) =
                    self.encode_expr(index, model, state, pre_state, mode, guards, path_cond)?;
                match base_kind {
                    ValueKind::Array { elem, len } => {
                        if mode == EncodeMode::Effect {
                            if let Some(n) = len {
                                self.emit_guarded(
                                    guards,
                                    path_cond,
                                    format!("(and (>= {idx_smt} 0) (< {idx_smt} {n}))"),
                                );
                            }
                        }
                        let sel = format!("(select {base_smt} {idx_smt})");
                        self.record_collection_key(base, &base_smt, &idx_smt, &sel, &elem, model);
                        Some((sel, *elem))
                    }
                    ValueKind::Map { val } => {
                        let sel = format!("(select {base_smt} {idx_smt})");
                        self.record_collection_key(base, &base_smt, &idx_smt, &sel, &val, model);
                        Some((sel, *val))
                    }
                    _ => None,
                }
            }
            ExprAst::DictLiteral(entries) => {
                let mut val_kind = default_uint.clone();
                let mut encoded_entries = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    let (ks, _) =
                        self.encode_expr(k, model, state, pre_state, mode, guards, path_cond)?;
                    let (vs, vk) =
                        self.encode_expr(v, model, state, pre_state, mode, guards, path_cond)?;
                    val_kind = vk;
                    encoded_entries.push((ks, vs));
                }
                let mut acc = format!(
                    "((as const (Array Int {})) {})",
                    val_kind.smt_sort(),
                    val_kind.default_smt_zero()
                );
                for (ks, vs) in encoded_entries {
                    acc = format!("(store {acc} {ks} {vs})");
                }
                Some((
                    acc,
                    ValueKind::Map {
                        val: Box::new(val_kind),
                    },
                ))
            }
            ExprAst::Unary { op, expr } => {
                let (inner, kind) =
                    self.encode_expr(expr, model, state, pre_state, mode, guards, path_cond)?;
                match op {
                    UnaryOp::Neg => {
                        let bits = match kind {
                            ValueKind::Signed { bits } | ValueKind::Unsigned { bits, .. } => bits,
                            _ => None,
                        };
                        Some((format!("(- {inner})"), ValueKind::Signed { bits }))
                    }
                    UnaryOp::Not => Some((format!("(not {inner})"), ValueKind::Bool)),
                }
            }
            ExprAst::Binary { op, left, right } => {
                let (lhs, lkind) =
                    self.encode_expr(left, model, state, pre_state, mode, guards, path_cond)?;
                let (rhs, rkind) =
                    self.encode_expr(right, model, state, pre_state, mode, guards, path_cond)?;
                match op {
                    BinOp::Or => Some((format!("(or {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::And => Some((format!("(and {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Eq => Some((format!("(= {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Ne => Some((format!("(distinct {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Lt => Some((format!("(< {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Le => Some((format!("(<= {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Gt => Some((format!("(> {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Ge => Some((format!("(>= {lhs} {rhs})"), ValueKind::Bool)),
                    BinOp::Add => {
                        let res_kind = if lkind.is_unsigned() && rkind.is_unsigned() {
                            default_uint
                        } else {
                            ValueKind::Signed { bits: None }
                        };
                        Some((format!("(+ {lhs} {rhs})"), res_kind))
                    }
                    BinOp::Sub => {
                        let unsigned = lkind.is_unsigned() && rkind.is_unsigned();
                        if mode == EncodeMode::Effect && unsigned {
                            self.emit_guarded(guards, path_cond, format!("(>= {lhs} {rhs})"));
                        }
                        let res_kind = if unsigned {
                            default_uint
                        } else {
                            ValueKind::Signed { bits: None }
                        };
                        Some((format!("(- {lhs} {rhs})"), res_kind))
                    }
                    BinOp::Mul => {
                        let unsigned = lkind.is_unsigned() && rkind.is_unsigned();
                        let res_kind = if unsigned {
                            default_uint
                        } else {
                            ValueKind::Signed { bits: None }
                        };
                        if is_smt_int_const(&lhs) || is_smt_int_const(&rhs) {
                            Some((format!("(* {lhs} {rhs})"), res_kind))
                        } else {
                            match mode {
                                EncodeMode::Invariant => {
                                    Some((format!("(* {lhs} {rhs})"), res_kind))
                                }
                                EncodeMode::Precondition => None,
                                EncodeMode::Effect => {
                                    let nl =
                                        self.fresh_unconstrained("__nl_mul", &res_kind, false);
                                    Some((nl, res_kind))
                                }
                            }
                        }
                    }
                    BinOp::Div | BinOp::Rem => {
                        let unsigned = lkind.is_unsigned() && rkind.is_unsigned();
                        let res_kind = if unsigned {
                            default_uint
                        } else {
                            ValueKind::Signed { bits: None }
                        };
                        let op_name = if *op == BinOp::Div { "div" } else { "mod" };
                        if parse_smt_int_const(&rhs) == Some(0) {
                            return match mode {
                                EncodeMode::Effect => {
                                    self.emit_guarded(guards, path_cond, "false".to_string());
                                    let sym =
                                        self.fresh_unconstrained("__div0", &res_kind, false);
                                    Some((sym, res_kind))
                                }
                                _ => None,
                            };
                        }
                        if is_smt_nonzero_int_const(&rhs) {
                            if let Some(c) = parse_smt_int_const(&rhs) {
                                if c > 0 {
                                    if lkind.is_unsigned() {
                                        return Some((
                                            format!("({op_name} {lhs} {rhs})"),
                                            res_kind,
                                        ));
                                    } else {
                                        return Some((
                                            format!(
                                                "(ite (>= {lhs} 0) ({op_name} {lhs} {rhs}) (- ({op_name} (- {lhs}) {rhs})))"
                                            ),
                                            res_kind,
                                        ));
                                    }
                                }
                            }
                        }
                        match mode {
                            EncodeMode::Invariant => {
                                Some((format!("({op_name} {lhs} {rhs})"), res_kind))
                            }
                            EncodeMode::Precondition => None,
                            EncodeMode::Effect => {
                                self.emit_guarded(
                                    guards,
                                    path_cond,
                                    format!("(distinct {rhs} 0)"),
                                );
                                let nl = self.fresh_unconstrained("__nl_div", &res_kind, false);
                                if unsigned {
                                    if *op == BinOp::Rem {
                                        self.emit_guarded(
                                            guards,
                                            path_cond,
                                            format!("(< {nl} {rhs})"),
                                        );
                                    } else {
                                        self.emit_guarded(
                                            guards,
                                            path_cond,
                                            format!("(<= {nl} {lhs})"),
                                        );
                                    }
                                }
                                Some((nl, res_kind))
                            }
                        }
                    }
                }
            }
            ExprAst::Call { name, args } => {
                if mode == EncodeMode::Invariant {
                    return None;
                }
                if let Some(helper) = model.helpers.get(name) {
                    let mut arg_vals = Vec::with_capacity(args.len());
                    for a in args {
                        arg_vals.push(self.encode_expr(
                            a, model, state, pre_state, mode, guards, path_cond,
                        )?);
                    }
                    let mut h_state = SymState {
                        state_exprs: state.state_exprs.clone(),
                        locals: BTreeMap::new(),
                        param_records: BTreeMap::new(),
                        scalar_params: BTreeMap::new(),
                    };
                    for (param, (val_smt, val_kind)) in
                        helper.params.iter().zip(arg_vals)
                    {
                        h_state
                            .scalar_params
                            .insert(param.name.clone(), (val_smt, val_kind));
                    }
                    let mut ret_val = None;
                    let mut dummy_reverted = false;
                    let mut dummy_early = Vec::new();
                    self.exec_instrs(
                        &helper.effects,
                        model,
                        &mut h_state,
                        guards,
                        path_cond,
                        0,
                        &mut dummy_reverted,
                        &mut ret_val,
                        &mut dummy_early,
                    );
                    if !dummy_early.is_empty() {
                        let (mut acc, mut kind) = if !dummy_reverted {
                            ret_val.unwrap_or_else(|| ("0".to_string(), default_uint.clone()))
                        } else {
                            let (_, _, rv) = dummy_early.pop().unwrap();
                            rv.unwrap_or_else(|| ("0".to_string(), default_uint.clone()))
                        };
                        for (g, _, rv) in dummy_early.into_iter().rev() {
                            if let Some((v, k)) = rv {
                                kind = k;
                                acc = format!("(ite {g} {v} {acc})");
                            }
                        }
                        return Some((acc, kind));
                    }
                    if dummy_reverted {
                        return None;
                    }
                    return ret_val;
                }
                if mode == EncodeMode::Effect {
                    let ret = self.fresh_unconstrained("__call_ret", &default_uint, false);
                    return Some((ret, default_uint));
                }
                None
            }
        }
    }

    /// Encodes an invariant refutation `(not <inv>)` using fresh Skolem IDs/keys (added to `self.scope`).
    pub fn encode_invariant_skolem(
        &mut self,
        cond: &str,
        model: &ContractModel,
        state: &SymState,
    ) -> Option<String> {
        let ast = parse_expr(cond)?;
        let mut multi_aliases: BTreeMap<(String, String), String> = BTreeMap::new();
        self.collect_multi_aliases(&ast, model, &mut multi_aliases);

        let free_indices = self.collect_inv_free_indices(&ast, model);
        let mut array_index_bounds: BTreeMap<String, Option<u64>> = BTreeMap::new();
        self.collect_index_bounds(&ast, model, &free_indices, &mut array_index_bounds);
        let mut index_field_syms: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.collect_index_field_syms(&ast, model, &free_indices, &mut index_field_syms);

        if multi_aliases.is_empty() && free_indices.is_empty() {
            let mut guards = Vec::new();
            let (expr, kind) = self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Invariant,
                &mut guards,
                None,
            )?;
            if kind != ValueKind::Bool && !is_boolean_expr(&ast) {
                return None;
            }
            return Some(expr);
        }

        let mut inv_state = state.clone();
        let mut alias_to_inst: BTreeMap<(String, String), String> = BTreeMap::new();
        for (rec_ty, alias) in multi_aliases.keys() {
            let qv = self.fresh_name(&format!("__q_{}", rec_ty.to_lowercase()));
            self.out.push_str(&format!("(declare-const {qv} Int)\n"));
            self.scope
                .inst_ids
                .entry(rec_ty.clone())
                .or_default()
                .insert(qv.clone());
            alias_to_inst.insert((rec_ty.clone(), alias.clone()), qv);
        }
        for idx_name in &free_indices {
            let bound = array_index_bounds.get(idx_name).copied().flatten();
            let qv = self.fresh_name(&format!("__q_idx_{idx_name}"));
            self.out.push_str(&format!("(declare-const {qv} Int)\n"));
            self.out.push_str(&format!("(assert (>= {qv} 0))\n"));
            if let Some(n) = bound {
                self.out.push_str(&format!("(assert (< {qv} {n}))\n"));
            }
            if let Some(syms) = index_field_syms.get(idx_name) {
                for sym in syms {
                    self.scope
                        .coll_keys
                        .entry(sym.clone())
                        .or_default()
                        .insert(qv.clone());
                }
            }
            inv_state.scalar_params.insert(
                idx_name.clone(),
                (
                    qv,
                    ValueKind::Unsigned {
                        bits: None,
                        enum_variants: None,
                    },
                ),
            );
        }

        let mut guards = Vec::new();
        let body = self.encode_inv_ast(&ast, model, &inv_state, &alias_to_inst, &mut guards)?;
        if !is_boolean_expr(&ast) {
            // Ensure boolean result even for single Bool field
            return Some(body);
        }
        Some(body)
    }

    /// Instantiates an invariant positively as Induction Hypothesis over all relevant IDs/keys in `scope`.
    pub fn encode_invariant_ih(
        &mut self,
        cond: &str,
        model: &ContractModel,
        state: &SymState,
        scope: &ScopeIds,
    ) -> Vec<String> {
        let Some(ast) = parse_expr(cond) else {
            return Vec::new();
        };
        let mut multi_aliases: BTreeMap<(String, String), String> = BTreeMap::new();
        self.collect_multi_aliases(&ast, model, &mut multi_aliases);
        let free_indices = self.collect_inv_free_indices(&ast, model);
        let mut index_field_syms: BTreeMap<String, Vec<String>> = BTreeMap::new();
        self.collect_index_field_syms(&ast, model, &free_indices, &mut index_field_syms);

        if multi_aliases.is_empty() && free_indices.is_empty() {
            let mut guards = Vec::new();
            if let Some((expr, _)) = self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Invariant,
                &mut guards,
                None,
            ) {
                return vec![expr];
            }
            return Vec::new();
        }

        let mut slots: Vec<SlotSpec> = Vec::new();
        for (rec_ty, alias) in multi_aliases.keys() {
            let mut ids: Vec<String> = scope
                .inst_ids
                .get(rec_ty)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            if ids.is_empty() {
                let fresh = self.fresh_name(&format!("__ih_{}", rec_ty.to_lowercase()));
                self.out.push_str(&format!("(declare-const {fresh} Int)\n"));
                ids.push(fresh);
            }
            slots.push(SlotSpec::MultiRecord {
                rec_ty: rec_ty.clone(),
                alias: alias.clone(),
                candidates: ids,
            });
        }
        for idx_name in &free_indices {
            let mut keys: Vec<String> = Vec::new();
            if let Some(syms) = index_field_syms.get(idx_name) {
                for sym in syms {
                    if let Some(ks) = scope.coll_keys.get(sym) {
                        for k in ks {
                            if !keys.contains(k) {
                                keys.push(k.clone());
                            }
                        }
                    }
                }
            }
            if keys.is_empty() {
                let fresh = self.fresh_name(&format!("__ih_idx_{idx_name}"));
                self.out.push_str(&format!("(declare-const {fresh} Int)\n"));
                self.out.push_str(&format!("(assert (>= {fresh} 0))\n"));
                keys.push(fresh);
            }
            slots.push(SlotSpec::FreeIndex {
                idx_name: idx_name.clone(),
                candidates: keys,
            });
        }

        let mut out = Vec::new();
        let mut alias_to_inst = BTreeMap::new();
        let mut inv_state = state.clone();
        self.instantiate_ih_recursive(
            &ast,
            model,
            &slots,
            0,
            &mut alias_to_inst,
            &mut inv_state,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn instantiate_ih_recursive(
        &mut self,
        ast: &ExprAst,
        model: &ContractModel,
        slots: &[SlotSpec],
        depth: usize,
        alias_to_inst: &mut BTreeMap<(String, String), String>,
        inv_state: &mut SymState,
        out: &mut Vec<String>,
    ) {
        if out.len() >= 32 {
            return;
        }
        if depth == slots.len() {
            let mut g = Vec::new();
            if let Some(expr) = self.encode_inv_ast(ast, model, inv_state, alias_to_inst, &mut g) {
                out.push(expr);
            }
            return;
        }
        match &slots[depth] {
            SlotSpec::MultiRecord {
                rec_ty,
                alias,
                candidates,
            } => {
                for cand in candidates {
                    alias_to_inst.insert((rec_ty.clone(), alias.clone()), cand.clone());
                    self.instantiate_ih_recursive(
                        ast,
                        model,
                        slots,
                        depth + 1,
                        alias_to_inst,
                        inv_state,
                        out,
                    );
                }
            }
            SlotSpec::FreeIndex {
                idx_name,
                candidates,
            } => {
                for cand in candidates {
                    inv_state.scalar_params.insert(
                        idx_name.clone(),
                        (
                            cand.clone(),
                            ValueKind::Unsigned {
                                bits: None,
                                enum_variants: None,
                            },
                        ),
                    );
                    self.instantiate_ih_recursive(
                        ast,
                        model,
                        slots,
                        depth + 1,
                        alias_to_inst,
                        inv_state,
                        out,
                    );
                }
            }
        }
    }

    fn collect_inv_free_indices(&self, ast: &ExprAst, model: &ContractModel) -> BTreeSet<String> {
        let mut known_non_index: BTreeSet<String> = BTreeSet::new();
        for k in model.alias_to_sym.keys() {
            known_non_index.insert(k.clone());
        }
        for k in model.consts.keys() {
            known_non_index.insert(k.clone());
        }
        for k in model.roles.keys() {
            known_non_index.insert(k.clone());
        }
        for k in model.record_alias_to_type.keys() {
            known_non_index.insert(k.clone());
        }
        known_non_index.insert("caller".into());
        known_non_index.insert("owner".into());
        known_non_index.insert("timestamp".into());

        let mut free_indices = BTreeSet::new();
        collect_free_index_idents(ast, &known_non_index, &mut free_indices);
        free_indices
    }

    fn collect_multi_aliases(
        &self,
        ast: &ExprAst,
        model: &ContractModel,
        out: &mut BTreeMap<(String, String), String>,
    ) {
        match ast {
            ExprAst::FieldAccess { base, .. } => {
                if let Some(dotted) = as_dotted_name(ast) {
                    if let Some(sym) = model.alias_to_sym.get(&dotted) {
                        if let Some(sv) = model.state_var_map.get(sym) {
                            if sv.is_multi_instance {
                                let base_alias =
                                    as_dotted_name(base).unwrap_or_else(|| sv.record_name.clone());
                                out.insert((sv.record_name.clone(), base_alias), sym.clone());
                                return;
                            }
                        }
                    }
                }
                self.collect_multi_aliases(base, model, out);
            }
            ExprAst::Ident(name) => {
                if let Some(sym) = model.alias_to_sym.get(name) {
                    if let Some(sv) = model.state_var_map.get(sym) {
                        if sv.is_multi_instance {
                            out.insert(
                                (sv.record_name.clone(), sv.record_name.clone()),
                                sym.clone(),
                            );
                        }
                    }
                }
            }
            ExprAst::Index { base, index } => {
                self.collect_multi_aliases(base, model, out);
                self.collect_multi_aliases(index, model, out);
            }
            ExprAst::Unary { expr, .. } | ExprAst::Old(expr) => {
                self.collect_multi_aliases(expr, model, out);
            }
            ExprAst::Binary { left, right, .. } => {
                self.collect_multi_aliases(left, model, out);
                self.collect_multi_aliases(right, model, out);
            }
            ExprAst::Call { args, .. } => {
                for a in args {
                    self.collect_multi_aliases(a, model, out);
                }
            }
            _ => {}
        }
    }

    fn collect_index_bounds(
        &self,
        ast: &ExprAst,
        model: &ContractModel,
        free_indices: &BTreeSet<String>,
        out: &mut BTreeMap<String, Option<u64>>,
    ) {
        match ast {
            ExprAst::Index { base, index } => {
                if let ExprAst::Ident(idx_name) = index.as_ref() {
                    if free_indices.contains(idx_name) {
                        if let Some(dotted) = as_dotted_name(base) {
                            if let Some(sym) = model.alias_to_sym.get(&dotted) {
                                if let Some(sv) = model.state_var_map.get(sym) {
                                    if let ValueKind::Array { len: Some(n), .. } = sv.kind {
                                        out.insert(idx_name.clone(), Some(n));
                                    }
                                }
                            }
                        }
                    }
                }
                self.collect_index_bounds(base, model, free_indices, out);
                self.collect_index_bounds(index, model, free_indices, out);
            }
            ExprAst::FieldAccess { base, .. }
            | ExprAst::Unary { expr: base, .. }
            | ExprAst::Old(base) => {
                self.collect_index_bounds(base, model, free_indices, out);
            }
            ExprAst::Binary { left, right, .. } => {
                self.collect_index_bounds(left, model, free_indices, out);
                self.collect_index_bounds(right, model, free_indices, out);
            }
            ExprAst::Call { args, .. } => {
                for a in args {
                    self.collect_index_bounds(a, model, free_indices, out);
                }
            }
            _ => {}
        }
    }

    fn collect_index_field_syms(
        &self,
        ast: &ExprAst,
        model: &ContractModel,
        free_indices: &BTreeSet<String>,
        out: &mut BTreeMap<String, Vec<String>>,
    ) {
        match ast {
            ExprAst::Index { base, index } => {
                if let ExprAst::Ident(idx_name) = index.as_ref() {
                    if free_indices.contains(idx_name) {
                        if let Some(dotted) = as_dotted_name(base) {
                            if let Some(sym) = model.alias_to_sym.get(&dotted) {
                                out.entry(idx_name.clone()).or_default().push(sym.clone());
                            }
                        }
                    }
                }
                self.collect_index_field_syms(base, model, free_indices, out);
                self.collect_index_field_syms(index, model, free_indices, out);
            }
            ExprAst::FieldAccess { base, .. }
            | ExprAst::Unary { expr: base, .. }
            | ExprAst::Old(base) => {
                self.collect_index_field_syms(base, model, free_indices, out);
            }
            ExprAst::Binary { left, right, .. } => {
                self.collect_index_field_syms(left, model, free_indices, out);
                self.collect_index_field_syms(right, model, free_indices, out);
            }
            ExprAst::Call { args, .. } => {
                for a in args {
                    self.collect_index_field_syms(a, model, free_indices, out);
                }
            }
            _ => {}
        }
    }

    fn encode_inv_ast(
        &mut self,
        ast: &ExprAst,
        model: &ContractModel,
        state: &SymState,
        alias_to_inst: &BTreeMap<(String, String), String>,
        guards: &mut Vec<String>,
    ) -> Option<String> {
        match ast {
            ExprAst::FieldAccess { base, .. } => {
                if let Some(dotted) = as_dotted_name(ast) {
                    if let Some(sym) = model.alias_to_sym.get(&dotted) {
                        if let Some(sv) = model.state_var_map.get(sym) {
                            if sv.is_multi_instance {
                                let base_alias = as_dotted_name(base)
                                    .unwrap_or_else(|| sv.record_name.clone());
                                let inst =
                                    alias_to_inst.get(&(sv.record_name.clone(), base_alias))?;
                                let arr = state.state_exprs.get(sym)?;
                                return Some(format!("(select {arr} {inst})"));
                            }
                        }
                    }
                }
                self.encode_expr(ast, model, state, None, EncodeMode::Invariant, guards, None)
                    .map(|(s, _)| s)
            }
            ExprAst::Ident(name) => {
                if let Some(sym) = model.alias_to_sym.get(name) {
                    if let Some(sv) = model.state_var_map.get(sym) {
                        if sv.is_multi_instance {
                            let inst = alias_to_inst
                                .get(&(sv.record_name.clone(), sv.record_name.clone()))?;
                            let arr = state.state_exprs.get(sym)?;
                            return Some(format!("(select {arr} {inst})"));
                        }
                    }
                }
                self.encode_expr(ast, model, state, None, EncodeMode::Invariant, guards, None)
                    .map(|(s, _)| s)
            }
            ExprAst::Index { base, index } => {
                let b = self.encode_inv_ast(base, model, state, alias_to_inst, guards)?;
                let i = self.encode_inv_ast(index, model, state, alias_to_inst, guards)?;
                Some(format!("(select {b} {i})"))
            }
            ExprAst::Unary { op, expr } => {
                let inner = self.encode_inv_ast(expr, model, state, alias_to_inst, guards)?;
                match op {
                    UnaryOp::Neg => Some(format!("(- {inner})")),
                    UnaryOp::Not => Some(format!("(not {inner})")),
                }
            }
            ExprAst::Binary { op, left, right } => {
                let l = self.encode_inv_ast(left, model, state, alias_to_inst, guards)?;
                let r = self.encode_inv_ast(right, model, state, alias_to_inst, guards)?;
                let smt_op = match op {
                    BinOp::Or => "or",
                    BinOp::And => "and",
                    BinOp::Eq => "=",
                    BinOp::Ne => "distinct",
                    BinOp::Lt => "<",
                    BinOp::Le => "<=",
                    BinOp::Gt => ">",
                    BinOp::Ge => ">=",
                    BinOp::Add => "+",
                    BinOp::Sub => "-",
                    BinOp::Mul => "*",
                    BinOp::Div => "div",
                    BinOp::Rem => "mod",
                };
                Some(format!("({smt_op} {l} {r})"))
            }
            _ => self
                .encode_expr(ast, model, state, None, EncodeMode::Invariant, guards, None)
                .map(|(s, _)| s),
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn exec_instrs(
        &mut self,
        instrs: &[ZirInstr],
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
        call_depth: usize,
        reverted: &mut bool,
        returned: &mut Option<(String, ValueKind)>,
        early_returns: &mut Vec<(String, SymState, Option<(String, ValueKind)>)>,
    ) {
        let mut active_pc: Option<String> = path_cond.map(|s| s.to_string());
        for instr in instrs {
            if *reverted || returned.is_some() {
                break;
            }
            let pc_ref = active_pc.as_deref();
            match instr {
                ZirInstr::Let { name, expr } => {
                    if let Some(parsed) = parse_expr(expr) {
                        if let Some((val, kind)) = self.encode_expr(
                            &parsed,
                            model,
                            state,
                            None,
                            EncodeMode::Effect,
                            guards,
                            pc_ref,
                        ) {
                            state.locals.insert(name.clone(), (val, kind));
                            continue;
                        }
                    }
                    let fallback_kind = ValueKind::Unsigned {
                        bits: None,
                        enum_variants: None,
                    };
                    let sym =
                        self.fresh_unconstrained(&format!("__let_{name}"), &fallback_kind, false);
                    state.locals.insert(name.clone(), (sym, fallback_kind));
                }
                ZirInstr::Assign { target, expr } => {
                    self.exec_assign(target, expr, model, state, guards, pc_ref);
                }
                ZirInstr::Mint { amount, to } => {
                    self.exec_mint(amount, to, model, state, guards, pc_ref);
                }
                ZirInstr::Burn { amount, from } => {
                    self.exec_burn(amount, from, model, state, guards, pc_ref);
                }
                ZirInstr::Transfer { amount, from, to } => {
                    self.exec_transfer(amount, from, to, model, state, guards, pc_ref);
                }
                ZirInstr::Create { type_name } => {
                    self.exec_create(type_name, model, state);
                }
                ZirInstr::Destroy { target } => {
                    self.exec_destroy(target, model, state);
                }
                ZirInstr::If {
                    cond,
                    then_effects,
                    else_effects,
                } => {
                    self.exec_if(
                        cond,
                        then_effects,
                        else_effects,
                        model,
                        state,
                        guards,
                        &mut active_pc,
                        call_depth,
                        reverted,
                        returned,
                        early_returns,
                    );
                }
                ZirInstr::ExternalCall { target } => {
                    self.exec_call(
                        target,
                        &[],
                        model,
                        state,
                        guards,
                        pc_ref,
                        call_depth,
                        reverted,
                    );
                }
                ZirInstr::CallWithArgs { target, args } => {
                    self.exec_call(
                        target,
                        args,
                        model,
                        state,
                        guards,
                        pc_ref,
                        call_depth,
                        reverted,
                    );
                }
                ZirInstr::Fail { .. } => {
                    *reverted = true;
                    break;
                }
                ZirInstr::Return { value } => {
                    let rv = value.as_deref().and_then(|v| {
                        let ast = parse_expr(v)?;
                        self.encode_expr(
                            &ast,
                            model,
                            state,
                            None,
                            EncodeMode::Effect,
                            guards,
                            pc_ref,
                        )
                    });
                    *returned = rv.or(Some((
                        "0".to_string(),
                        ValueKind::Unsigned {
                            bits: None,
                            enum_variants: None,
                        },
                    )));
                    break;
                }
                ZirInstr::Ensure { .. } => {}
            }
        }
    }

    fn exec_assign(
        &mut self,
        target: &str,
        expr: &str,
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
    ) {
        let Some(target_ast) = parse_expr(target) else {
            return;
        };
        let encoded_rhs = parse_expr(expr).and_then(|ast| {
            self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Effect,
                guards,
                path_cond,
            )
        });

        if let ExprAst::Ident(local_name) = &target_ast {
            if state.locals.contains_key(local_name) {
                if let Some((rhs_smt, rhs_kind)) = encoded_rhs {
                    state.locals.insert(local_name.clone(), (rhs_smt, rhs_kind));
                } else {
                    let kind = state.locals[local_name].1.clone();
                    let sym =
                        self.fresh_unconstrained(&format!("__mut_{local_name}"), &kind, false);
                    state.locals.insert(local_name.clone(), (sym, kind));
                }
                return;
            }
        }

        let (root_ast, index_asts) = split_index_chain(&target_ast);
        let Some(dotted) = as_dotted_name(root_ast) else {
            return;
        };
        let Some((base, field)) = dotted.split_once('.') else {
            return;
        };

        let resolved = if let Some((rec_ty, inst_opt)) = state.param_records.get(base) {
            let sym = format!("{}_{}", rec_ty.to_lowercase(), field);
            model
                .state_var_map
                .get(&sym)
                .map(|sv| (sv.clone(), inst_opt.clone()))
        } else if let Some(sym) = model.alias_to_sym.get(&dotted) {
            model.state_var_map.get(sym).map(|sv| (sv.clone(), None))
        } else {
            None
        };

        let Some((sv, inst_opt)) = resolved else {
            for other_sv in &model.state_vars {
                if other_sv.field_name == field {
                    let sym = self.fresh_unconstrained(
                        &format!("__havoc_{}", other_sv.sym),
                        &other_sv.kind,
                        other_sv.is_multi_instance,
                    );
                    state.state_exprs.insert(other_sv.sym.clone(), sym);
                }
            }
            return;
        };

        let mut idx_smts = Vec::new();
        if let Some(inst) = inst_opt {
            idx_smts.push(inst);
        }
        let mut cur_kind = &sv.kind;
        for (depth, idx_ast) in index_asts.iter().enumerate() {
            let Some((idx_smt, _)) = self.encode_expr(
                idx_ast,
                model,
                state,
                None,
                EncodeMode::Effect,
                guards,
                path_cond,
            ) else {
                let sym = self.fresh_unconstrained(
                    &format!("__havoc_{}", sv.sym),
                    &sv.kind,
                    sv.is_multi_instance,
                );
                state.state_exprs.insert(sv.sym.clone(), sym);
                return;
            };
            if depth == 0 {
                self.scope
                    .coll_keys
                    .entry(sv.sym.clone())
                    .or_default()
                    .insert(idx_smt.clone());
            }
            if let ValueKind::Array { elem, len } = cur_kind {
                if let Some(n) = len {
                    self.emit_guarded(
                        guards,
                        path_cond,
                        format!("(and (>= {idx_smt} 0) (< {idx_smt} {n}))"),
                    );
                }
                cur_kind = elem.as_ref();
            } else if let ValueKind::Map { val } = cur_kind {
                cur_kind = val.as_ref();
            }
            idx_smts.push(idx_smt);
        }

        let val_smt = if let Some((rhs_smt, _)) = encoded_rhs {
            rhs_smt
        } else {
            self.fresh_unconstrained(&format!("__havoc_{}", sv.sym), cur_kind, false)
        };

        let cur_expr = state
            .state_exprs
            .get(&sv.sym)
            .cloned()
            .unwrap_or_else(|| sv.sym.clone());
        let next_expr = if idx_smts.is_empty() {
            val_smt
        } else {
            build_nested_store(&cur_expr, &idx_smts, &val_smt)
        };
        state.state_exprs.insert(sv.sym.clone(), next_expr);
    }

    fn resolve_balance_target(
        &self,
        var: &str,
        model: &ContractModel,
        state: &SymState,
    ) -> Option<(StateVar, Option<String>)> {
        let base = var.split('.').next().unwrap_or(var).trim();
        let (rec_ty, inst_opt) = state.param_records.get(base)?;
        let fields = model.records.get(rec_ty)?;
        let candidates: Vec<&StateVar> = fields
            .iter()
            .filter_map(|f| {
                let sym = format!("{}_{}", rec_ty.to_lowercase(), f.name);
                let sv = model.state_var_map.get(&sym)?;
                if f.ty == "Amount"
                    || f.ty.starts_with("Amount<")
                    || f.name == "amount"
                    || f.name == "balance"
                {
                    Some(sv)
                } else {
                    None
                }
            })
            .collect();
        if candidates.len() == 1 {
            Some((candidates[0].clone(), inst_opt.clone()))
        } else {
            None
        }
    }

    fn exec_mint(
        &mut self,
        amount: &str,
        to: &str,
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
    ) {
        let amt_smt = parse_expr(amount).and_then(|ast| {
            self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Effect,
                guards,
                path_cond,
            )
        });
        if let (Some((sv, inst_opt)), Some((amt, _))) =
            (self.resolve_balance_target(to, model, state), amt_smt)
        {
            let cur_arr = state.state_exprs[&sv.sym].clone();
            let next_expr = match inst_opt {
                Some(inst) => {
                    let cur_val = format!("(select {cur_arr} {inst})");
                    format!("(store {cur_arr} {inst} (+ {cur_val} {amt}))")
                }
                None => format!("(+ {cur_arr} {amt})"),
            };
            state.state_exprs.insert(sv.sym, next_expr);
        } else {
            self.havoc_resource_balances(to, model, state);
        }
    }

    fn exec_burn(
        &mut self,
        amount: &str,
        from: &str,
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
    ) {
        let amt_smt = parse_expr(amount).and_then(|ast| {
            self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Effect,
                guards,
                path_cond,
            )
        });
        if let (Some((sv, inst_opt)), Some((amt, _))) =
            (self.resolve_balance_target(from, model, state), amt_smt)
        {
            let cur_arr = state.state_exprs[&sv.sym].clone();
            let next_expr = match inst_opt {
                Some(inst) => {
                    let cur_val = format!("(select {cur_arr} {inst})");
                    self.emit_guarded(guards, path_cond, format!("(>= {cur_val} {amt})"));
                    format!("(store {cur_arr} {inst} (- {cur_val} {amt}))")
                }
                None => {
                    self.emit_guarded(guards, path_cond, format!("(>= {cur_arr} {amt})"));
                    format!("(- {cur_arr} {amt})")
                }
            };
            state.state_exprs.insert(sv.sym, next_expr);
        } else {
            self.havoc_resource_balances(from, model, state);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_transfer(
        &mut self,
        amount: &str,
        from: &str,
        to: &str,
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
    ) {
        let amt_smt = parse_expr(amount).and_then(|ast| {
            self.encode_expr(
                &ast,
                model,
                state,
                None,
                EncodeMode::Effect,
                guards,
                path_cond,
            )
        });
        let Some((amt, _)) = amt_smt else {
            self.havoc_resource_balances(from, model, state);
            self.havoc_resource_balances(to, model, state);
            return;
        };

        let from_res = self.resolve_balance_target(from, model, state);
        let to_res = self.resolve_balance_target(to, model, state);

        match (from_res, to_res) {
            (Some((fsv, Some(f_inst))), Some((tsv, Some(t_inst)))) if fsv.sym == tsv.sym => {
                let cur_arr = state.state_exprs[&fsv.sym].clone();
                let f_cur = format!("(select {cur_arr} {f_inst})");
                self.emit_guarded(guards, path_cond, format!("(>= {f_cur} {amt})"));
                let mid_arr = format!("(store {cur_arr} {f_inst} (- {f_cur} {amt}))");
                let t_mid = format!("(select {mid_arr} {t_inst})");
                let next_arr = format!("(store {mid_arr} {t_inst} (+ {t_mid} {amt}))");
                state.state_exprs.insert(fsv.sym, next_arr);
            }
            (Some((fsv, f_inst)), Some((tsv, t_inst))) => {
                let f_cur_arr = state.state_exprs[&fsv.sym].clone();
                let f_next = match f_inst {
                    Some(fi) => {
                        let fv = format!("(select {f_cur_arr} {fi})");
                        self.emit_guarded(guards, path_cond, format!("(>= {fv} {amt})"));
                        format!("(store {f_cur_arr} {fi} (- {fv} {amt}))")
                    }
                    None => {
                        self.emit_guarded(guards, path_cond, format!("(>= {f_cur_arr} {amt})"));
                        format!("(- {f_cur_arr} {amt})")
                    }
                };
                state.state_exprs.insert(fsv.sym, f_next);

                let t_cur_arr = state.state_exprs[&tsv.sym].clone();
                let t_next = match t_inst {
                    Some(ti) => {
                        let tv = format!("(select {t_cur_arr} {ti})");
                        format!("(store {t_cur_arr} {ti} (+ {tv} {amt}))")
                    }
                    None => format!("(+ {t_cur_arr} {amt})"),
                };
                state.state_exprs.insert(tsv.sym, t_next);
            }
            (Some((fsv, f_inst)), None) => {
                let f_cur_arr = state.state_exprs[&fsv.sym].clone();
                let f_next = match f_inst {
                    Some(fi) => {
                        let fv = format!("(select {f_cur_arr} {fi})");
                        self.emit_guarded(guards, path_cond, format!("(>= {fv} {amt})"));
                        format!("(store {f_cur_arr} {fi} (- {fv} {amt}))")
                    }
                    None => {
                        self.emit_guarded(guards, path_cond, format!("(>= {f_cur_arr} {amt})"));
                        format!("(- {f_cur_arr} {amt})")
                    }
                };
                state.state_exprs.insert(fsv.sym, f_next);
            }
            (None, Some((tsv, t_inst))) => {
                let t_cur_arr = state.state_exprs[&tsv.sym].clone();
                let t_next = match t_inst {
                    Some(ti) => {
                        let tv = format!("(select {t_cur_arr} {ti})");
                        format!("(store {t_cur_arr} {ti} (+ {tv} {amt}))")
                    }
                    None => format!("(+ {t_cur_arr} {amt})"),
                };
                state.state_exprs.insert(tsv.sym, t_next);
            }
            (None, None) => {}
        }
    }

    fn havoc_resource_balances(&mut self, var: &str, model: &ContractModel, state: &mut SymState) {
        let base = var.split('.').next().unwrap_or(var).trim();
        if let Some((rec_ty, _)) = state.param_records.get(base).cloned() {
            for sv in &model.state_vars {
                if sv.record_name == rec_ty
                    && (sv.field_name == "amount" || sv.field_name == "balance")
                {
                    let fresh = self.fresh_unconstrained(
                        &format!("__havoc_{}", sv.sym),
                        &sv.kind,
                        sv.is_multi_instance,
                    );
                    state.state_exprs.insert(sv.sym.clone(), fresh);
                }
            }
        }
    }

    fn exec_create(&mut self, type_name: &str, model: &ContractModel, state: &mut SymState) {
        if !model.records.contains_key(type_name) {
            return;
        }
        let inst = self.fresh_name(&format!("__created_{}", type_name.to_lowercase()));
        self.out.push_str(&format!("(declare-const {inst} Int)\n"));
        self.scope
            .inst_ids
            .entry(type_name.to_string())
            .or_default()
            .insert(inst.clone());
        for sv in &model.state_vars {
            if sv.record_name == type_name && sv.is_multi_instance {
                let fresh_val =
                    self.fresh_unconstrained(&format!("__new_{}", sv.sym), &sv.kind, false);
                let cur_arr = state.state_exprs[&sv.sym].clone();
                state
                    .state_exprs
                    .insert(sv.sym.clone(), format!("(store {cur_arr} {inst} {fresh_val})"));
            }
        }
    }

    fn exec_destroy(&mut self, target: &str, model: &ContractModel, state: &mut SymState) {
        let base = target.split('.').next().unwrap_or(target).trim();
        let Some((rec_ty, inst_opt)) = state.param_records.get(base).cloned() else {
            return;
        };
        for sv in &model.state_vars {
            if sv.record_name == rec_ty {
                match &inst_opt {
                    Some(inst) => {
                        let fresh_val = self.fresh_unconstrained(
                            &format!("__dest_{}", sv.sym),
                            &sv.kind,
                            false,
                        );
                        let cur_arr = state.state_exprs[&sv.sym].clone();
                        state.state_exprs.insert(
                            sv.sym.clone(),
                            format!("(store {cur_arr} {inst} {fresh_val})"),
                        );
                    }
                    None => {
                        let fresh = self.fresh_unconstrained(
                            &format!("__dest_{}", sv.sym),
                            &sv.kind,
                            sv.is_multi_instance,
                        );
                        state.state_exprs.insert(sv.sym.clone(), fresh);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn exec_if(
        &mut self,
        cond: &str,
        then_effects: &[ZirInstr],
        else_effects: &[ZirInstr],
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        active_pc: &mut Option<String>,
        call_depth: usize,
        reverted: &mut bool,
        returned: &mut Option<(String, ValueKind)>,
        early_returns: &mut Vec<(String, SymState, Option<(String, ValueKind)>)>,
    ) {
        let path_cond = active_pc.as_deref();
        let Some(cond_ast) = parse_expr(cond) else {
            self.havoc_branch_targets(then_effects, model, state);
            self.havoc_branch_targets(else_effects, model, state);
            return;
        };
        let Some((cond_smt, _)) = self.encode_expr(
            &cond_ast,
            model,
            state,
            None,
            EncodeMode::Effect,
            guards,
            path_cond,
        ) else {
            self.havoc_branch_targets(then_effects, model, state);
            self.havoc_branch_targets(else_effects, model, state);
            return;
        };

        let then_pc = match path_cond {
            Some(pc) => format!("(and {pc} {cond_smt})"),
            None => cond_smt.clone(),
        };
        let else_pc = match path_cond {
            Some(pc) => format!("(and {pc} (not {cond_smt}))"),
            None => format!("(not {cond_smt})"),
        };

        let mut then_state = state.clone();
        let mut then_rev = false;
        let mut then_ret = None;
        self.exec_instrs(
            then_effects,
            model,
            &mut then_state,
            guards,
            Some(&then_pc),
            call_depth,
            &mut then_rev,
            &mut then_ret,
            early_returns,
        );

        let mut else_state = state.clone();
        let mut else_rev = false;
        let mut else_ret = None;
        self.exec_instrs(
            else_effects,
            model,
            &mut else_state,
            guards,
            Some(&else_pc),
            call_depth,
            &mut else_rev,
            &mut else_ret,
            early_returns,
        );

        if then_rev && else_rev {
            *reverted = true;
            return;
        }
        if then_rev {
            self.emit_guarded(guards, path_cond, format!("(not {cond_smt})"));
            if let Some(rv) = else_ret {
                *returned = Some(rv);
            }
            *active_pc = Some(else_pc);
            *state = else_state;
            return;
        }
        if else_rev {
            self.emit_guarded(guards, path_cond, cond_smt);
            if let Some(rv) = then_ret {
                *returned = Some(rv);
            }
            *active_pc = Some(then_pc);
            *state = then_state;
            return;
        }

        if then_ret.is_some() && else_ret.is_some() {
            merge_states(&cond_smt, &then_state, &else_state, state);
            if let (Some((tv, tk)), Some((ev, _))) = (then_ret, else_ret) {
                *returned = Some((format!("(ite {cond_smt} {tv} {ev})"), tk));
            }
            return;
        }
        if then_ret.is_some() {
            early_returns.push((then_pc, then_state, then_ret));
            *active_pc = Some(else_pc);
            *state = else_state;
            return;
        }
        if else_ret.is_some() {
            early_returns.push((else_pc, else_state, else_ret));
            *active_pc = Some(then_pc);
            *state = then_state;
            return;
        }

        merge_states(&cond_smt, &then_state, &else_state, state);
    }

    fn havoc_branch_targets(
        &mut self,
        instrs: &[ZirInstr],
        model: &ContractModel,
        state: &mut SymState,
    ) {
        for instr in instrs {
            match instr {
                ZirInstr::Assign { target, .. } => {
                    let base_target = target.split('[').next().unwrap_or(target);
                    if let Some((_, field)) = base_target.split_once('.') {
                        for sv in &model.state_vars {
                            if sv.field_name == field {
                                let f = self.fresh_unconstrained(
                                    &format!("__havoc_{}", sv.sym),
                                    &sv.kind,
                                    sv.is_multi_instance,
                                );
                                state.state_exprs.insert(sv.sym.clone(), f);
                            }
                        }
                    }
                }
                ZirInstr::If {
                    then_effects,
                    else_effects,
                    ..
                } => {
                    self.havoc_branch_targets(then_effects, model, state);
                    self.havoc_branch_targets(else_effects, model, state);
                }
                _ => {}
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_call(
        &mut self,
        target: &str,
        args: &[String],
        model: &ContractModel,
        state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
        call_depth: usize,
        reverted: &mut bool,
    ) {
        if call_depth >= 3 {
            self.havoc_call_args(args, model, state);
            return;
        }

        if let Some(helper) = model.helpers.get(target) {
            let mut h_state = SymState {
                state_exprs: state.state_exprs.clone(),
                locals: BTreeMap::new(),
                param_records: BTreeMap::new(),
                scalar_params: BTreeMap::new(),
            };
            self.bind_call_args(
                &helper.params,
                args,
                model,
                state,
                &mut h_state,
                guards,
                path_cond,
                "__hlp",
            );
            let mut h_ret = None;
            let mut h_early = Vec::new();
            self.exec_instrs(
                &helper.effects,
                model,
                &mut h_state,
                guards,
                path_cond,
                call_depth + 1,
                reverted,
                &mut h_ret,
                &mut h_early,
            );
            if !*reverted {
                state.state_exprs = h_state.state_exprs;
            }
            return;
        }

        if let Some(act) = model.find_action(target) {
            let mut a_state = SymState {
                state_exprs: state.state_exprs.clone(),
                locals: BTreeMap::new(),
                param_records: BTreeMap::new(),
                scalar_params: BTreeMap::new(),
            };
            self.bind_call_args(
                &act.params,
                args,
                model,
                state,
                &mut a_state,
                guards,
                path_cond,
                "__call",
            );
            for req in &act.requires {
                if let Some(ast) = parse_expr(req) {
                    if let Some((req_smt, _)) = self.encode_expr(
                        &ast,
                        model,
                        &a_state,
                        None,
                        EncodeMode::Precondition,
                        guards,
                        path_cond,
                    ) {
                        self.emit_guarded(guards, path_cond, req_smt);
                    }
                }
            }
            let mut a_ret = None;
            let mut a_early = Vec::new();
            self.exec_instrs(
                &act.effects,
                model,
                &mut a_state,
                guards,
                path_cond,
                call_depth + 1,
                reverted,
                &mut a_ret,
                &mut a_early,
            );
            if !*reverted {
                if !a_early.is_empty() {
                    let mut merged = a_state;
                    for (g, st, _) in a_early.into_iter().rev() {
                        let mut tmp = merged.clone();
                        merge_states(&g, &st, &merged, &mut tmp);
                        merged = tmp;
                    }
                    state.state_exprs = merged.state_exprs;
                } else {
                    state.state_exprs = a_state.state_exprs;
                }
            }
            return;
        }

        self.havoc_call_args(args, model, state);
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_call_args(
        &mut self,
        callee_params: &[ZirParam],
        args: &[String],
        model: &ContractModel,
        caller_state: &SymState,
        callee_state: &mut SymState,
        guards: &mut Vec<String>,
        path_cond: Option<&str>,
        prefix: &str,
    ) {
        if args.is_empty() {
            self.bind_params(callee_params, model, callee_state, prefix);
            return;
        }
        for (i, p) in callee_params.iter().enumerate() {
            if let Some(arg_str) = args.get(i) {
                let trimmed = arg_str.trim();
                if model.records.contains_key(&p.ty) {
                    if let Some((rec_ty, inst_opt)) = caller_state.param_records.get(trimmed) {
                        callee_state
                            .param_records
                            .insert(p.name.clone(), (rec_ty.clone(), inst_opt.clone()));
                    } else if model.multi_instance_records.contains(&p.ty) {
                        let inst = self.fresh_name(&format!("{prefix}_inst_{}", p.name));
                        self.out.push_str(&format!("(declare-const {inst} Int)\n"));
                        self.scope
                            .inst_ids
                            .entry(p.ty.clone())
                            .or_default()
                            .insert(inst.clone());
                        callee_state
                            .param_records
                            .insert(p.name.clone(), (p.ty.clone(), Some(inst)));
                    } else {
                        callee_state
                            .param_records
                            .insert(p.name.clone(), (p.ty.clone(), None));
                    }
                } else if let Some(ast) = parse_expr(trimmed) {
                    if let Some(val_kind) = self.encode_expr(
                        &ast,
                        model,
                        caller_state,
                        None,
                        EncodeMode::Effect,
                        guards,
                        path_cond,
                    ) {
                        callee_state.scalar_params.insert(p.name.clone(), val_kind);
                    } else if let Some(k) = parse_type_str_to_kind(&p.ty, &model.enum_sizes) {
                        let sym =
                            self.fresh_unconstrained(&format!("{prefix}_{}", p.name), &k, false);
                        callee_state.scalar_params.insert(p.name.clone(), (sym, k));
                    }
                }
            } else {
                self.bind_params(std::slice::from_ref(p), model, callee_state, prefix);
            }
        }
    }

    fn havoc_call_args(&mut self, args: &[String], model: &ContractModel, state: &mut SymState) {
        for arg in args {
            let base = arg.trim().split('.').next().unwrap_or(arg.trim());
            if let Some((rec_ty, inst_opt)) = state.param_records.get(base).cloned() {
                for sv in &model.state_vars {
                    if sv.record_name == rec_ty {
                        match &inst_opt {
                            Some(inst) => {
                                let fresh_val = self.fresh_unconstrained(
                                    &format!("__ext_{}", sv.sym),
                                    &sv.kind,
                                    false,
                                );
                                let cur_arr = state.state_exprs[&sv.sym].clone();
                                state.state_exprs.insert(
                                    sv.sym.clone(),
                                    format!("(store {cur_arr} {inst} {fresh_val})"),
                                );
                            }
                            None => {
                                let fresh = self.fresh_unconstrained(
                                    &format!("__ext_{}", sv.sym),
                                    &sv.kind,
                                    sv.is_multi_instance,
                                );
                                state.state_exprs.insert(sv.sym.clone(), fresh);
                            }
                        }
                    }
                }
            }
        }
    }
}

enum SlotSpec {
    MultiRecord {
        rec_ty: String,
        alias: String,
        candidates: Vec<String>,
    },
    FreeIndex {
        idx_name: String,
        candidates: Vec<String>,
    },
}

fn merge_states(cond_smt: &str, then_st: &SymState, else_st: &SymState, out: &mut SymState) {
    let keys: Vec<String> = out.state_exprs.keys().cloned().collect();
    for k in keys {
        let tv = then_st.state_exprs.get(&k);
        let ev = else_st.state_exprs.get(&k);
        if let (Some(t), Some(e)) = (tv, ev) {
            if t != e {
                out.state_exprs
                    .insert(k, format!("(ite {cond_smt} {t} {e})"));
            } else {
                out.state_exprs.insert(k, t.clone());
            }
        }
    }
    let local_keys: Vec<String> = out.locals.keys().cloned().collect();
    for lk in local_keys {
        if let (Some((tv, tk)), Some((ev, _))) = (then_st.locals.get(&lk), else_st.locals.get(&lk))
        {
            if tv != ev {
                out.locals
                    .insert(lk, (format!("(ite {cond_smt} {tv} {ev})"), tk.clone()));
            } else {
                out.locals.insert(lk, (tv.clone(), tk.clone()));
            }
        }
    }
}

fn is_boolean_expr(ast: &ExprAst) -> bool {
    matches!(
        ast,
        ExprAst::Bool(_)
            | ExprAst::Unary {
                op: UnaryOp::Not,
                ..
            }
            | ExprAst::Binary {
                op: BinOp::Or
                    | BinOp::And
                    | BinOp::Eq
                    | BinOp::Ne
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge,
                ..
            }
    )
}

fn build_nested_store(arr: &str, indices: &[String], val: &str) -> String {
    if indices.is_empty() {
        val.to_string()
    } else {
        let inner = format!("(select {arr} {})", indices[0]);
        let updated = build_nested_store(&inner, &indices[1..], val);
        format!("(store {arr} {} {updated})", indices[0])
    }
}

pub fn emit_initial_constraints(
    builder: &mut SmtBuilder,
    module: &ZirModule,
    model: &ContractModel,
    target_state: &SymState,
    include_mutated: bool,
) {
    let mutated = model.collect_mutated_symbols(module);
    let mut init_mutated: BTreeSet<String> = BTreeSet::new();

    if let Some(init) = &module.init {
        let mut init_state = SymState::from_model_vars(model, Some("__pre_init"));
        builder.emit_state_decls(model, &init_state);

        for sv in &model.state_vars {
            if let Some(def_expr) = &sv.default_expr {
                if let Some(ast) = parse_expr(def_expr) {
                    let mut g = Vec::new();
                    if let Some((def_smt, _)) = builder.encode_expr(
                        &ast,
                        model,
                        &init_state,
                        None,
                        EncodeMode::Effect,
                        &mut g,
                        None,
                    ) {
                        if sv.is_multi_instance {
                            let pre_sym = init_state.state_exprs[&sv.sym].clone();
                            builder.out.push_str(&format!(
                                "(assert (= {pre_sym} ((as const (Array Int {})) {def_smt})))\n",
                                sv.kind.smt_sort()
                            ));
                        }
                    }
                }
            } else if sv.kind.is_collection() && !sv.is_multi_instance {
                let pre_sym = init_state.state_exprs[&sv.sym].clone();
                builder.out.push_str(&format!(
                    "(assert (= {pre_sym} {}))\n",
                    sv.kind.default_smt_zero()
                ));
            }
        }

        let param_types: BTreeMap<&str, &str> = init
            .params
            .iter()
            .map(|p| (p.name.as_str(), p.ty.as_str()))
            .collect();
        collect_init_mutated(&init.effects, &param_types, model, module, &mut init_mutated);

        builder.bind_params(&init.params, model, &mut init_state, "__init");
        let init_scope = builder.scope.clone();
        builder.emit_scope_domain_bounds(model, &init_state, &init_scope);

        for req in &init.requires {
            let forbidden = if include_mutated {
                &init_mutated
            } else {
                &mutated
            };
            if model.expr_references_any(req, &param_types, forbidden) {
                continue;
            }
            if !include_mutated && model.expr_references_any(req, &param_types, &init_mutated) {
                continue;
            }
            if let Some(ast) = parse_expr(req) {
                let mut g = Vec::new();
                if let Some((req_smt, _)) = builder.encode_expr(
                    &ast,
                    model,
                    &init_state,
                    None,
                    EncodeMode::Precondition,
                    &mut g,
                    None,
                ) {
                    builder.out.push_str(&format!("; init requires: {req}\n"));
                    builder.out.push_str(&format!("(assert {req_smt})\n"));
                }
            }
        }

        let mut guards = Vec::new();
        let mut reverted = false;
        let mut ret = None;
        let mut early = Vec::new();
        builder.exec_instrs(
            &init.effects,
            model,
            &mut init_state,
            &mut guards,
            None,
            0,
            &mut reverted,
            &mut ret,
            &mut early,
        );
        for g in guards {
            builder.out.push_str(&format!("(assert {g})\n"));
        }
        let init_assigned = init_mutated.clone();

        for sv in &model.state_vars {
            if !include_mutated && mutated.contains(&sv.sym) {
                continue;
            }
            let target_sym = &target_state.state_exprs[&sv.sym];
            if init_assigned.contains(&sv.sym) {
                let post_init = &init_state.state_exprs[&sv.sym];
                builder
                    .out
                    .push_str(&format!("; init assignment for {}\n", sv.sym));
                builder
                    .out
                    .push_str(&format!("(assert (= {target_sym} {post_init}))\n"));
            } else {
                emit_default_for_var(builder, model, target_state, sv);
            }
        }
    } else {
        for sv in &model.state_vars {
            if !include_mutated && mutated.contains(&sv.sym) {
                continue;
            }
            emit_default_for_var(builder, model, target_state, sv);
        }
    }
}

fn emit_default_for_var(
    builder: &mut SmtBuilder,
    model: &ContractModel,
    target_state: &SymState,
    sv: &StateVar,
) {
    let target_sym = &target_state.state_exprs[&sv.sym];
    if let Some(def_expr) = &sv.default_expr {
        if let Some(ast) = parse_expr(def_expr) {
            let mut g = Vec::new();
            if let Some((def_smt, _)) = builder.encode_expr(
                &ast,
                model,
                target_state,
                None,
                EncodeMode::Effect,
                &mut g,
                None,
            ) {
                builder
                    .out
                    .push_str(&format!("; default value for {}\n", sv.sym));
                if sv.is_multi_instance {
                    builder.out.push_str(&format!(
                        "(assert (= {target_sym} ((as const (Array Int {})) {def_smt})))\n",
                        sv.kind.smt_sort()
                    ));
                } else {
                    builder
                        .out
                        .push_str(&format!("(assert (= {target_sym} {def_smt}))\n"));
                }
            }
        }
    } else if sv.kind.is_collection() && !sv.is_multi_instance {
        builder.out.push_str(&format!(
            "(assert (= {target_sym} {}))\n",
            sv.kind.default_smt_zero()
        ));
    }
}

fn collect_init_mutated(
    instrs: &[ZirInstr],
    param_types: &BTreeMap<&str, &str>,
    model: &ContractModel,
    module: &ZirModule,
    out: &mut BTreeSet<String>,
) {
    for instr in instrs {
        match instr {
            ZirInstr::Assign { target, .. } => {
                model.mark_mutated_field(target, param_types, out);
            }
            ZirInstr::Mint { to, .. } => {
                model.mark_resource_balance_mutated(to, param_types, module, out);
            }
            ZirInstr::Burn { from, .. } => {
                model.mark_resource_balance_mutated(from, param_types, module, out);
            }
            ZirInstr::Transfer { from, to, .. } => {
                model.mark_resource_balance_mutated(from, param_types, module, out);
                model.mark_resource_balance_mutated(to, param_types, module, out);
            }
            ZirInstr::Create { type_name } => {
                if let Some(fields) = model.records.get(type_name) {
                    for f in fields {
                        let sym = format!("{}_{}", type_name.to_lowercase(), f.name);
                        if model.state_var_map.contains_key(&sym) {
                            out.insert(sym);
                        }
                    }
                }
            }
            ZirInstr::Destroy { target } => {
                let base = target.split('.').next().unwrap_or(target);
                if let Some(&ty) = param_types.get(base) {
                    if let Some(fields) = model.records.get(ty) {
                        for f in fields {
                            let sym = format!("{}_{}", ty.to_lowercase(), f.name);
                            if model.state_var_map.contains_key(&sym) {
                                out.insert(sym);
                            }
                        }
                    }
                }
            }
            ZirInstr::If {
                then_effects,
                else_effects,
                ..
            } => {
                collect_init_mutated(then_effects, param_types, model, module, out);
                collect_init_mutated(else_effects, param_types, model, module, out);
            }
            _ => {}
        }
    }
}

pub struct ActionStepCtx<'a> {
    pub action: &'a ZirAction,
    pub action_idx: usize,
    pub model: &'a ContractModel,
    pub encodable_invs: &'a [(String, String)],
    pub target_invs: &'a [(String, String)],
    pub check_ensures: bool,
    pub with_model: bool,
    pub assert_ih: bool,
}

pub fn execute_action_transition(
    builder: &mut SmtBuilder,
    action: &ZirAction,
    action_idx: usize,
    model: &ContractModel,
    pre_state: &SymState,
) -> Option<(SymState, SymState, Vec<String>)> {
    if action
        .effects
        .iter()
        .any(|i| matches!(i, ZirInstr::Fail { .. }))
    {
        return None;
    }
    let mut act_state = SymState {
        state_exprs: pre_state.state_exprs.clone(),
        locals: BTreeMap::new(),
        param_records: BTreeMap::new(),
        scalar_params: BTreeMap::new(),
    };
    builder.bind_params(
        &action.params,
        model,
        &mut act_state,
        &format!("__act{action_idx}"),
    );
    let entry_state = act_state.clone();

    let mut conds = Vec::new();
    for req in &action.requires {
        if let Some(ast) = parse_expr(req) {
            if let Some((req_smt, _)) = builder.encode_expr(
                &ast,
                model,
                &act_state,
                None,
                EncodeMode::Precondition,
                &mut conds,
                None,
            ) {
                conds.push(req_smt);
            }
        }
    }

    let mut reverted = false;
    let mut ret = None;
    let mut early = Vec::new();
    builder.exec_instrs(
        &action.effects,
        model,
        &mut act_state,
        &mut conds,
        None,
        0,
        &mut reverted,
        &mut ret,
        &mut early,
    );
    if reverted && early.is_empty() {
        return None;
    }

    if !early.is_empty() {
        let merged = if !reverted {
            let mut acc = act_state;
            for (g, st, _) in early.into_iter().rev() {
                let mut tmp = acc.clone();
                merge_states(&g, &st, &acc, &mut tmp);
                acc = tmp;
            }
            acc
        } else {
            let (g0, st0, _) = early.remove(0);
            if early.is_empty() {
                conds.push(g0);
                st0
            } else {
                let mut disj = vec![g0];
                let mut acc = st0;
                for (g, st, _) in early {
                    disj.push(g.clone());
                    let mut tmp = acc.clone();
                    merge_states(&g, &st, &acc, &mut tmp);
                    acc = tmp;
                }
                conds.push(format!("(or {})", disj.join(" ")));
                acc
            }
        };
        act_state = merged;
    }

    Some((entry_state, act_state, conds))
}

pub fn emit_action_step_query(
    builder: &mut SmtBuilder,
    ctx: &ActionStepCtx<'_>,
    pre_state: &SymState,
) -> (usize, Vec<(String, String)>) {
    let ensures = ctx
        .model
        .action_ensures
        .get(&ctx.action.name)
        .cloned()
        .unwrap_or_default();
    if ctx.target_invs.is_empty() && (!ctx.check_ensures || ensures.is_empty()) {
        return (0, Vec::new());
    }
    if ctx
        .action
        .effects
        .iter()
        .any(|i| matches!(i, ZirInstr::Fail { .. }))
    {
        return (0, Vec::new());
    }

    if !ctx.with_model {
        builder
            .out
            .push_str(&format!("; inductive step for action {}\n", ctx.action.name));
        builder.out.push_str("(push 1)\n");
    }

    let saved_scope = builder.scope.clone();
    let saved_caller = builder.caller_sym.clone();
    let saved_owner = builder.owner_sym.clone();
    let saved_ts = builder.timestamp_sym.clone();
    let saved_str_intern = builder.str_intern.clone();
    builder.scope = ScopeIds::default();

    let Some((entry_state, post_state, conds)) =
        execute_action_transition(builder, ctx.action, ctx.action_idx, ctx.model, pre_state)
    else {
        builder.scope = saved_scope;
        if !ctx.with_model {
            builder.caller_sym = saved_caller;
            builder.owner_sym = saved_owner;
            builder.timestamp_sym = saved_ts;
            builder.str_intern = saved_str_intern;
            builder.out.push_str("(pop 1)\n");
        }
        return (0, Vec::new());
    };

    // Encode post-state invariants first so any Skolem IDs/keys are added to `builder.scope`
    let mut encoded_posts = Vec::new();
    for (inv_name, inv_cond) in ctx.target_invs {
        if let Some(post_expr) = builder.encode_invariant_skolem(inv_cond, ctx.model, &post_state) {
            encoded_posts.push((inv_name.clone(), post_expr));
        }
    }

    let mut encoded_ensures = Vec::new();
    let mut skipped_ensures = Vec::new();
    if ctx.check_ensures {
        for (ens_idx, ens_expr) in ensures.iter().enumerate() {
            let encoded = parse_expr(ens_expr).and_then(|ast| {
                let mut g = Vec::new();
                builder
                    .encode_expr(
                        &ast,
                        ctx.model,
                        &post_state,
                        Some(&entry_state),
                        EncodeMode::Invariant,
                        &mut g,
                        None,
                    )
                    .map(|(s, _)| s)
            });
            if let Some(ens_smt) = encoded {
                encoded_ensures.push((ens_idx, ens_smt));
            } else {
                skipped_ensures.push((ctx.action.name.clone(), ens_expr.clone()));
            }
        }
    }

    // Emit pre-state domain bounds and instantiated IH over all IDs/keys in `step_scope`
    let mut step_scope = builder.scope.clone();
    step_scope.add_from_state(&entry_state);
    builder.emit_scope_domain_bounds(ctx.model, pre_state, &step_scope);

    if ctx.assert_ih {
        for (inv_name, inv_cond) in ctx.encodable_invs {
            let ih_list = builder.encode_invariant_ih(inv_cond, ctx.model, pre_state, &step_scope);
            for ih_smt in ih_list {
                builder
                    .out
                    .push_str(&format!("; IH {inv_name}: {inv_cond}\n"));
                builder.out.push_str(&format!("(assert {ih_smt})\n"));
            }
        }
    }

    for c in conds {
        builder.out.push_str(&format!("(assert {c})\n"));
    }

    let mut emitted = 0usize;
    for (ens_idx, ens_smt) in encoded_ensures {
        emitted += 1;
        if ctx.with_model {
            builder.out.push_str(&format!(
                "(assert (not {ens_smt}))\n(check-sat)\n(get-model)\n"
            ));
        } else {
            builder
                .out
                .push_str(&format!("(echo \"ENS:{}:{ens_idx}\")\n", ctx.action_idx));
            builder.out.push_str("(push 1)\n");
            builder.out.push_str(&format!("(assert (not {ens_smt}))\n"));
            builder.out.push_str("(check-sat)\n");
            builder.out.push_str("(pop 1)\n");
        }
    }

    for (inv_name, post_expr) in encoded_posts {
        emitted += 1;
        if ctx.with_model {
            builder.out.push_str(&format!(
                "(assert (not {post_expr}))\n(check-sat)\n(get-model)\n"
            ));
        } else {
            builder
                .out
                .push_str(&format!("(echo \"STEP:{}:{inv_name}\")\n", ctx.action_idx));
            builder.out.push_str("(push 1)\n");
            builder.out.push_str(&format!("(assert (not {post_expr}))\n"));
            builder.out.push_str("(check-sat)\n");
            builder.out.push_str("(pop 1)\n");
        }
    }

    builder.scope = saved_scope;
    if !ctx.with_model {
        builder.caller_sym = saved_caller;
        builder.owner_sym = saved_owner;
        builder.timestamp_sym = saved_ts;
        builder.str_intern = saved_str_intern;
        builder.out.push_str("(pop 1)\n");
    } else {
        builder.scope.merge_from(&step_scope);
    }
    (emitted, skipped_ensures)
}

pub fn emit_any_action_transition(
    builder: &mut SmtBuilder,
    module: &ZirModule,
    model: &ContractModel,
    pre_state: &SymState,
    post_state: &SymState,
    choice_sym: &str,
) -> Vec<(usize, String)> {
    builder
        .out
        .push_str(&format!("(declare-const {choice_sym} Int)\n"));

    let mut branches: Vec<(usize, String, SymState, Vec<String>)> = Vec::new();
    for (idx, act) in module.actions.iter().enumerate() {
        let mut local_builder = SmtBuilder {
            out: String::new(),
            fresh_counter: builder.fresh_counter,
            str_intern: builder.str_intern.clone(),
            caller_sym: builder.caller_sym.clone(),
            owner_sym: builder.owner_sym.clone(),
            timestamp_sym: builder.timestamp_sym.clone(),
            scope: ScopeIds::default(),
            coll_expr_origins: BTreeMap::new(),
        };
        if let Some((_, act_post, conds)) =
            execute_action_transition(&mut local_builder, act, idx, model, pre_state)
        {
            builder.fresh_counter = local_builder.fresh_counter;
            builder.str_intern = local_builder.str_intern;
            builder.caller_sym = local_builder.caller_sym;
            builder.owner_sym = local_builder.owner_sym;
            builder.timestamp_sym = local_builder.timestamp_sym;
            builder.scope.merge_from(&local_builder.scope);
            builder.out.push_str(&local_builder.out);
            branches.push((idx, act.name.clone(), act_post, conds));
        }
    }

    if branches.is_empty() {
        builder.out.push_str("(assert false)\n");
        return Vec::new();
    }

    builder.out.push_str(&format!(
        "(assert (and (>= {choice_sym} 0) (< {choice_sym} {})))\n",
        branches.len()
    ));

    let mut active = Vec::with_capacity(branches.len());
    for (sel_idx, (act_idx, act_name, act_post, conds)) in branches.into_iter().enumerate() {
        let sel_eq = format!("(= {choice_sym} {sel_idx})");
        for c in conds {
            builder
                .out
                .push_str(&format!("(assert (=> {sel_eq} {c}))\n"));
        }
        for sv in &model.state_vars {
            let p_sym = &post_state.state_exprs[&sv.sym];
            let b_expr = &act_post.state_exprs[&sv.sym];
            builder
                .out
                .push_str(&format!("(assert (=> {sel_eq} (= {p_sym} {b_expr})))\n"));
        }
        active.push((act_idx, act_name));
    }
    active
}

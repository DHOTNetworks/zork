//! Contract symbol table, type metadata, alias resolution, and multi-instance / collection classification.

use std::collections::{BTreeMap, BTreeSet};

use zork_ir::{
    ZirAction, ZirField, ZirFieldMeta, ZirHelper, ZirInstr, ZirMetadata, ZirModule, ZirParam,
};

use crate::expr::{as_dotted_name, parse_expr, ExprAst};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueKind {
    Unsigned { bits: Option<u16>, enum_variants: Option<usize> },
    Signed { bits: Option<u16> },
    Bool,
    Array { elem: Box<ValueKind>, len: Option<u64> },
    Map { val: Box<ValueKind> },
}

impl ValueKind {
    pub fn smt_sort(&self) -> String {
        match self {
            ValueKind::Unsigned { .. } | ValueKind::Signed { .. } => "Int".to_string(),
            ValueKind::Bool => "Bool".to_string(),
            ValueKind::Array { elem, .. } | ValueKind::Map { val: elem } => {
                format!("(Array Int {})", elem.smt_sort())
            }
        }
    }

    pub fn is_unsigned(&self) -> bool {
        matches!(self, ValueKind::Unsigned { .. })
    }

    pub fn is_collection(&self) -> bool {
        matches!(self, ValueKind::Array { .. } | ValueKind::Map { .. })
    }

    pub fn default_smt_zero(&self) -> String {
        match self {
            ValueKind::Unsigned { .. } | ValueKind::Signed { .. } => "0".to_string(),
            ValueKind::Bool => "false".to_string(),
            ValueKind::Array { elem, .. } | ValueKind::Map { val: elem } => {
                format!(
                    "((as const (Array Int {})) {})",
                    elem.smt_sort(),
                    elem.default_smt_zero()
                )
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct StateVar {
    pub sym: String,
    pub record_name: String,
    pub field_name: String,
    pub kind: ValueKind,
    pub is_multi_instance: bool,
    pub default_expr: Option<String>,
}

pub struct ContractModel {
    pub records: BTreeMap<String, Vec<ZirField>>,
    pub multi_instance_records: BTreeSet<String>,
    pub use_auflia: bool,
    pub state_vars: Vec<StateVar>,
    pub state_var_map: BTreeMap<String, StateVar>,
    /// Maps alias like `config.quorum`, `sub.amount`, `supply` -> canonical `StateVar.sym`
    pub alias_to_sym: BTreeMap<String, String>,
    /// Maps alias like `config` or `sub` -> `record_name` (when unambiguous)
    pub record_alias_to_type: BTreeMap<String, String>,
    pub enum_variants: BTreeMap<(String, String), usize>,
    pub enum_sizes: BTreeMap<String, usize>,
    pub consts: BTreeMap<String, (String, ValueKind)>,
    pub roles: BTreeMap<String, String>,
    pub helpers: BTreeMap<String, ZirHelper>,
    pub action_ensures: BTreeMap<String, Vec<String>>,
    pub has_any_ensures: bool,
    pub actions: Vec<ZirAction>,
}

pub fn parse_scalar_bits(ty: &str) -> Option<(u16, bool)> {
    match ty {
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

pub fn parse_type_str_to_kind(
    ty: &str,
    enum_sizes: &BTreeMap<String, usize>,
) -> Option<ValueKind> {
    let t = ty.trim();
    if t == "Bool" {
        return Some(ValueKind::Bool);
    }
    if t == "Address" || t == "Bps" {
        return Some(ValueKind::Unsigned {
            bits: None,
            enum_variants: None,
        });
    }
    if let Some(&n) = enum_sizes.get(t) {
        return Some(ValueKind::Unsigned {
            bits: Some(8),
            enum_variants: Some(n),
        });
    }
    if let Some((bits, signed)) = parse_scalar_bits(t) {
        return if signed {
            Some(ValueKind::Signed { bits: Some(bits) })
        } else {
            Some(ValueKind::Unsigned {
                bits: Some(bits),
                enum_variants: None,
            })
        };
    }
    if t == "Amount" {
        return Some(ValueKind::Unsigned {
            bits: Some(128),
            enum_variants: None,
        });
    }
    if let Some(inner) = t.strip_prefix("Amount<").and_then(|s| s.strip_suffix('>')) {
        let first = inner.split(',').next().unwrap_or("u128").trim();
        if let Some((bits, signed)) = parse_scalar_bits(first) {
            return if signed {
                Some(ValueKind::Signed { bits: Some(bits) })
            } else {
                Some(ValueKind::Unsigned {
                    bits: Some(bits),
                    enum_variants: None,
                })
            };
        }
        return Some(ValueKind::Unsigned {
            bits: Some(128),
            enum_variants: None,
        });
    }
    if t == "Dict" || t == "Map" {
        return Some(ValueKind::Map {
            val: Box::new(ValueKind::Unsigned {
                bits: None,
                enum_variants: None,
            }),
        });
    }
    if let Some(inner) = t
        .strip_prefix("Dict<")
        .or_else(|| t.strip_prefix("Map<"))
        .and_then(|s| s.strip_suffix('>'))
    {
        if let Some((_, val_str)) = split_top_level_comma(inner) {
            let val_kind = parse_type_str_to_kind(val_str, enum_sizes).unwrap_or(
                ValueKind::Unsigned {
                    bits: None,
                    enum_variants: None,
                },
            );
            return Some(ValueKind::Map {
                val: Box::new(val_kind),
            });
        }
    }
    if t == "Array" || t == "List" {
        return Some(ValueKind::Array {
            elem: Box::new(ValueKind::Unsigned {
                bits: None,
                enum_variants: None,
            }),
            len: None,
        });
    }
    if let Some(inner) = t.strip_prefix("Array<").and_then(|s| s.strip_suffix('>')) {
        if let Some((elem_str, len_str)) = split_top_level_comma(inner) {
            let elem_kind = parse_type_str_to_kind(elem_str, enum_sizes).unwrap_or(
                ValueKind::Unsigned {
                    bits: None,
                    enum_variants: None,
                },
            );
            let len = len_str.trim().parse::<u64>().ok();
            return Some(ValueKind::Array {
                elem: Box::new(elem_kind),
                len,
            });
        }
    }
    if let Some(inner) = t.strip_prefix("List<").and_then(|s| s.strip_suffix('>')) {
        let elem_kind = parse_type_str_to_kind(inner, enum_sizes).unwrap_or(
            ValueKind::Unsigned {
                bits: None,
                enum_variants: None,
            },
        );
        return Some(ValueKind::Array {
            elem: Box::new(elem_kind),
            len: None,
        });
    }
    // Fallback for generic u*/i* names
    if t.starts_with('u') && t[1..].chars().all(|c| c.is_ascii_digit()) && t.len() > 1 {
        return Some(ValueKind::Unsigned {
            bits: t[1..].parse::<u16>().ok(),
            enum_variants: None,
        });
    }
    if t.starts_with('i') && t[1..].chars().all(|c| c.is_ascii_digit()) && t.len() > 1 {
        return Some(ValueKind::Signed {
            bits: t[1..].parse::<u16>().ok(),
        });
    }
    None
}

fn split_top_level_comma(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                return Some((s[..idx].trim(), s[idx + 1..].trim()));
            }
            _ => {}
        }
    }
    None
}

fn value_kind_for_field(
    rec_name: &str,
    field: &ZirField,
    field_meta_map: &BTreeMap<(String, String), ZirFieldMeta>,
    enum_sizes: &BTreeMap<String, usize>,
) -> Option<ValueKind> {
    if let Some(fm) = field_meta_map.get(&(rec_name.to_string(), field.name.clone())) {
        if let Some(k) = parse_type_str_to_kind(&fm.full_ty, enum_sizes) {
            return Some(k);
        }
        if fm.key_ty.is_some() {
            let val = fm
                .val_ty
                .as_deref()
                .and_then(|vt| parse_type_str_to_kind(vt, enum_sizes))
                .unwrap_or(ValueKind::Unsigned {
                    bits: None,
                    enum_variants: None,
                });
            return Some(ValueKind::Map { val: Box::new(val) });
        }
        if fm.array_len.is_some() {
            let elem = fm
                .val_ty
                .as_deref()
                .and_then(|vt| parse_type_str_to_kind(vt, enum_sizes))
                .unwrap_or(ValueKind::Unsigned {
                    bits: None,
                    enum_variants: None,
                });
            return Some(ValueKind::Array {
                elem: Box::new(elem),
                len: fm.array_len,
            });
        }
        if let Some(bits) = fm.bits {
            return if fm.is_signed {
                Some(ValueKind::Signed { bits: Some(bits) })
            } else {
                Some(ValueKind::Unsigned {
                    bits: Some(bits),
                    enum_variants: enum_sizes.get(&field.ty).copied(),
                })
            };
        }
    }
    parse_type_str_to_kind(&field.ty, enum_sizes)
}

fn scan_instrs_for_multi_instance(
    instrs: &[ZirInstr],
    param_types: &BTreeMap<&str, &str>,
    records: &BTreeMap<String, Vec<ZirField>>,
    multi: &mut BTreeSet<String>,
) {
    for instr in instrs {
        match instr {
            ZirInstr::Create { type_name } => {
                if records.contains_key(type_name) {
                    multi.insert(type_name.clone());
                }
            }
            ZirInstr::Destroy { target } => {
                let base = target.split('.').next().unwrap_or(target);
                if let Some(&ty) = param_types.get(base) {
                    if records.contains_key(ty) {
                        multi.insert(ty.to_string());
                    }
                }
            }
            ZirInstr::If {
                then_effects,
                else_effects,
                ..
            } => {
                scan_instrs_for_multi_instance(then_effects, param_types, records, multi);
                scan_instrs_for_multi_instance(else_effects, param_types, records, multi);
            }
            _ => {}
        }
    }
}

fn count_param_record_types(params: &[ZirParam], records: &BTreeMap<String, Vec<ZirField>>, multi: &mut BTreeSet<String>) {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for p in params {
        if records.contains_key(&p.ty) {
            *counts.entry(p.ty.as_str()).or_insert(0) += 1;
        }
    }
    for (ty, c) in counts {
        if c >= 2 {
            multi.insert(ty.to_string());
        }
    }
}

impl ContractModel {
    pub fn build(module: &ZirModule, meta: &ZirMetadata) -> Self {
        let mut enum_variants = BTreeMap::new();
        let mut enum_sizes = BTreeMap::new();
        for e in &meta.enums {
            enum_sizes.insert(e.name.clone(), e.variants.len());
            for (idx, v) in e.variants.iter().enumerate() {
                enum_variants.insert((e.name.clone(), v.clone()), idx);
            }
        }

        let mut field_meta_map = BTreeMap::new();
        for fm in &meta.field_meta {
            field_meta_map.insert(
                (fm.record_name.clone(), fm.field_name.clone()),
                fm.clone(),
            );
        }

        let mut records = BTreeMap::new();
        for rec in module.entities.iter().chain(module.resources.iter()) {
            records.insert(rec.name.clone(), rec.fields.clone());
        }

        // Detect multi-instance records
        let mut multi_instance_records = BTreeSet::new();
        if let Some(init) = &module.init {
            count_param_record_types(&init.params, &records, &mut multi_instance_records);
            let ptypes: BTreeMap<&str, &str> = init
                .params
                .iter()
                .map(|p| (p.name.as_str(), p.ty.as_str()))
                .collect();
            scan_instrs_for_multi_instance(
                &init.effects,
                &ptypes,
                &records,
                &mut multi_instance_records,
            );
        }
        for action in &module.actions {
            count_param_record_types(&action.params, &records, &mut multi_instance_records);
            let ptypes: BTreeMap<&str, &str> = action
                .params
                .iter()
                .map(|p| (p.name.as_str(), p.ty.as_str()))
                .collect();
            scan_instrs_for_multi_instance(
                &action.effects,
                &ptypes,
                &records,
                &mut multi_instance_records,
            );
        }
        for helper in &meta.helpers {
            count_param_record_types(&helper.params, &records, &mut multi_instance_records);
            let ptypes: BTreeMap<&str, &str> = helper
                .params
                .iter()
                .map(|p| (p.name.as_str(), p.ty.as_str()))
                .collect();
            scan_instrs_for_multi_instance(
                &helper.effects,
                &ptypes,
                &records,
                &mut multi_instance_records,
            );
        }

        // Build state variables and alias mappings
        let mut state_vars = Vec::new();
        let mut state_var_map = BTreeMap::new();
        let mut alias_to_sym = BTreeMap::new();
        let mut record_alias_to_type = BTreeMap::new();
        let mut bare_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut has_collections = false;

        for rec in module.entities.iter().chain(module.resources.iter()) {
            let is_multi = multi_instance_records.contains(&rec.name);
            record_alias_to_type.insert(rec.name.clone(), rec.name.clone());
            record_alias_to_type.insert(rec.name.to_lowercase(), rec.name.clone());
            for f in &rec.fields {
                let Some(kind) = value_kind_for_field(&rec.name, f, &field_meta_map, &enum_sizes)
                else {
                    continue;
                };
                if kind.is_collection() {
                    has_collections = true;
                }
                let sym = format!("{}_{}", rec.name.to_lowercase(), f.name);
                let sv = StateVar {
                    sym: sym.clone(),
                    record_name: rec.name.clone(),
                    field_name: f.name.clone(),
                    kind,
                    is_multi_instance: is_multi,
                    default_expr: f.default.clone(),
                };
                state_vars.push(sv.clone());
                state_var_map.insert(sym.clone(), sv);

                alias_to_sym.insert(format!("{}.{}", rec.name, f.name), sym.clone());
                alias_to_sym.insert(
                    format!("{}.{}", rec.name.to_lowercase(), f.name),
                    sym.clone(),
                );
                alias_to_sym.insert(sym.clone(), sym);
                *bare_counts.entry(f.name.clone()).or_insert(0) += 1;
            }
        }

        // 1. Bind `init` parameter aliases (highest precedence among param aliases).
        let mut init_bound_params: BTreeSet<String> = BTreeSet::new();
        if let Some(init) = &module.init {
            for p in &init.params {
                if let Some(fields) = records.get(&p.ty) {
                    init_bound_params.insert(p.name.clone());
                    record_alias_to_type.insert(p.name.clone(), p.ty.clone());
                    for f in fields {
                        let sym = format!("{}_{}", p.ty.to_lowercase(), f.name);
                        if state_var_map.contains_key(&sym) {
                            alias_to_sym.insert(format!("{}.{}", p.name, f.name), sym);
                        }
                    }
                }
            }
        }

        // 2. Collect parameter aliases across actions and helpers for unambiguous resolution.
        let mut param_candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for p in module
            .actions
            .iter()
            .flat_map(|a| a.params.iter())
            .chain(meta.helpers.iter().flat_map(|h| h.params.iter()))
        {
            if records.contains_key(&p.ty) {
                param_candidates
                    .entry(p.name.clone())
                    .or_default()
                    .insert(p.ty.clone());
            }
        }

        for (pname, rec_tys) in &param_candidates {
            if init_bound_params.contains(pname) {
                continue;
            }
            if rec_tys.len() == 1 {
                let rec_ty = rec_tys.iter().next().expect("non-empty");
                record_alias_to_type
                    .entry(pname.clone())
                    .or_insert_with(|| rec_ty.clone());
                if let Some(fields) = records.get(rec_ty) {
                    for f in fields {
                        let sym = format!("{}_{}", rec_ty.to_lowercase(), f.name);
                        if state_var_map.contains_key(&sym) {
                            alias_to_sym.insert(format!("{pname}.{}", f.name), sym);
                        }
                    }
                }
            } else {
                // Disambiguate per field name if only one candidate record has that field.
                let mut field_matches: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for rec_ty in rec_tys {
                    if let Some(fields) = records.get(rec_ty) {
                        for f in fields {
                            let sym = format!("{}_{}", rec_ty.to_lowercase(), f.name);
                            if state_var_map.contains_key(&sym) {
                                field_matches
                                    .entry(f.name.clone())
                                    .or_default()
                                    .push(sym);
                            }
                        }
                    }
                }
                for (fname, syms) in field_matches {
                    if syms.len() == 1 {
                        alias_to_sym.insert(format!("{pname}.{fname}"), syms[0].clone());
                    }
                }
            }
        }

        // 3. Bare unique field names.
        for rec in module.entities.iter().chain(module.resources.iter()) {
            for f in &rec.fields {
                if bare_counts.get(&f.name).copied().unwrap_or(0) == 1 {
                    let sym = format!("{}_{}", rec.name.to_lowercase(), f.name);
                    if state_var_map.contains_key(&sym) {
                        alias_to_sym.entry(f.name.clone()).or_insert(sym);
                    }
                }
            }
        }

        let mut consts = BTreeMap::new();
        for c in &meta.consts {
            let kind = parse_type_str_to_kind(&c.ty, &enum_sizes).unwrap_or(
                ValueKind::Unsigned {
                    bits: None,
                    enum_variants: None,
                },
            );
            consts.insert(c.name.clone(), (c.value.clone(), kind));
        }

        let mut roles = BTreeMap::new();
        for r in &meta.roles {
            roles.insert(r.name.clone(), r.target.clone());
        }

        let mut helpers = BTreeMap::new();
        for h in &meta.helpers {
            helpers.insert(h.name.clone(), h.clone());
        }

        let mut action_ensures: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for am in &meta.action_meta {
            let entry = action_ensures.entry(am.name.clone()).or_default();
            for e in &am.ensures {
                if !entry.contains(e) {
                    entry.push(e.clone());
                }
            }
        }
        for act in &module.actions {
            let entry = action_ensures.entry(act.name.clone()).or_default();
            for instr in &act.effects {
                if let ZirInstr::Ensure { expr } = instr {
                    if !entry.contains(expr) {
                        entry.push(expr.clone());
                    }
                }
            }
        }
        let has_any_ensures = action_ensures.values().any(|v| !v.is_empty());

        let use_auflia = !multi_instance_records.is_empty() || has_collections;

        ContractModel {
            records,
            multi_instance_records,
            use_auflia,
            state_vars,
            state_var_map,
            alias_to_sym,
            record_alias_to_type,
            enum_variants,
            enum_sizes,
            consts,
            roles,
            helpers,
            action_ensures,
            has_any_ensures,
            actions: module.actions.clone(),
        }
    }

    pub fn find_action(&self, name: &str) -> Option<&ZirAction> {
        self.actions.iter().find(|a| a.name == name)
    }

    pub fn logic_name(&self) -> &'static str {
        if self.use_auflia {
            "QF_AUFLIA"
        } else {
            "QF_LIA"
        }
    }

    /// Resolves `target` (e.g. `s.fee_bps`, `ledger.scores[u]`, `Config.limit`) with local `param_types`.
    pub fn resolve_target_sym(
        &self,
        target: &str,
        param_types: &BTreeMap<&str, &str>,
    ) -> Option<(String, Option<String>)> {
        let parsed = parse_expr(target)?;
        let (root, _) = crate::expr::split_index_chain(&parsed);
        let dotted = as_dotted_name(root)?;
        let (base, field) = dotted.split_once('.')?;
        if let Some(&ty) = param_types.get(base) {
            let sym = format!("{}_{}", ty.to_lowercase(), field);
            if self.state_var_map.contains_key(&sym) {
                return Some((sym, Some(base.to_string())));
            }
        }
        if self.records.contains_key(base) {
            let sym = format!("{}_{}", base.to_lowercase(), field);
            if self.state_var_map.contains_key(&sym) {
                return Some((sym, None));
            }
        }
        if let Some(sym) = self.alias_to_sym.get(&dotted) {
            return Some((sym.clone(), Some(base.to_string())));
        }
        None
    }

    pub fn mark_mutated_field(
        &self,
        target: &str,
        param_types: &BTreeMap<&str, &str>,
        mutated: &mut BTreeSet<String>,
    ) {
        let base_target = target.split('[').next().unwrap_or(target);
        let Some((_, field)) = base_target.split_once('.') else {
            return;
        };
        if let Some((sym, _)) = self.resolve_target_sym(target, param_types) {
            mutated.insert(sym);
            return;
        }
        for (rec_name, fields) in &self.records {
            if fields.iter().any(|f| f.name == field) {
                let sym = format!("{}_{}", rec_name.to_lowercase(), field);
                if self.state_var_map.contains_key(&sym) {
                    mutated.insert(sym);
                }
            }
        }
    }

    pub fn mark_resource_balance_mutated(
        &self,
        var: &str,
        param_types: &BTreeMap<&str, &str>,
        module: &ZirModule,
        mutated: &mut BTreeSet<String>,
    ) {
        let base = var.split('.').next().unwrap_or(var);
        if let Some(&ty) = param_types.get(base) {
            if let Some(fields) = self.records.get(ty) {
                for f in fields {
                    let sym = format!("{}_{}", ty.to_lowercase(), f.name);
                    if self.state_var_map.contains_key(&sym)
                        && (f.ty == "Amount"
                            || f.ty.starts_with("Amount<")
                            || f.name == "amount"
                            || f.name == "balance")
                    {
                        mutated.insert(sym);
                    }
                }
            }
        } else {
            for rec in &module.resources {
                for f in &rec.fields {
                    let sym = format!("{}_{}", rec.name.to_lowercase(), f.name);
                    if self.state_var_map.contains_key(&sym)
                        && (f.ty == "Amount"
                            || f.ty.starts_with("Amount<")
                            || f.name == "amount"
                            || f.name == "balance")
                    {
                        mutated.insert(sym);
                    }
                }
            }
        }
    }

    pub fn collect_action_mutated_symbols(
        &self,
        action: &ZirAction,
        module: &ZirModule,
    ) -> BTreeSet<String> {
        let mut mutated = BTreeSet::new();
        let mut visited_calls = BTreeSet::new();
        self.collect_instrs_mutated(
            &action.effects,
            &action.params,
            module,
            &mut visited_calls,
            &mut mutated,
        );
        mutated
    }

    fn collect_instrs_mutated(
        &self,
        instrs: &[ZirInstr],
        params: &[ZirParam],
        module: &ZirModule,
        visited_calls: &mut BTreeSet<String>,
        mutated: &mut BTreeSet<String>,
    ) {
        let param_types: BTreeMap<&str, &str> = params
            .iter()
            .map(|p| (p.name.as_str(), p.ty.as_str()))
            .collect();
        for instr in instrs {
            match instr {
                ZirInstr::Assign { target, .. } => {
                    self.mark_mutated_field(target, &param_types, mutated);
                }
                ZirInstr::Mint { to, .. } => {
                    self.mark_resource_balance_mutated(to, &param_types, module, mutated);
                }
                ZirInstr::Burn { from, .. } => {
                    self.mark_resource_balance_mutated(from, &param_types, module, mutated);
                }
                ZirInstr::Transfer { from, to, .. } => {
                    self.mark_resource_balance_mutated(from, &param_types, module, mutated);
                    self.mark_resource_balance_mutated(to, &param_types, module, mutated);
                }
                ZirInstr::Create { type_name } => {
                    if let Some(fields) = self.records.get(type_name) {
                        for f in fields {
                            let sym = format!("{}_{}", type_name.to_lowercase(), f.name);
                            if self.state_var_map.contains_key(&sym) {
                                mutated.insert(sym);
                            }
                        }
                    }
                }
                ZirInstr::Destroy { target } => {
                    let base = target.split('.').next().unwrap_or(target);
                    if let Some(&ty) = param_types.get(base) {
                        if let Some(fields) = self.records.get(ty) {
                            for f in fields {
                                let sym = format!("{}_{}", ty.to_lowercase(), f.name);
                                if self.state_var_map.contains_key(&sym) {
                                    mutated.insert(sym);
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
                    self.collect_instrs_mutated(then_effects, params, module, visited_calls, mutated);
                    self.collect_instrs_mutated(else_effects, params, module, visited_calls, mutated);
                }
                ZirInstr::ExternalCall { target } => {
                    self.collect_call_mutated(target, &[], &param_types, module, visited_calls, mutated);
                }
                ZirInstr::CallWithArgs { target, args } => {
                    self.collect_call_mutated(target, args, &param_types, module, visited_calls, mutated);
                }
                _ => {}
            }
        }
    }

    fn collect_call_mutated(
        &self,
        target: &str,
        args: &[String],
        caller_param_types: &BTreeMap<&str, &str>,
        module: &ZirModule,
        visited_calls: &mut BTreeSet<String>,
        mutated: &mut BTreeSet<String>,
    ) {
        if let Some(helper) = self.helpers.get(target) {
            if visited_calls.insert(format!("h:{target}")) {
                self.collect_instrs_mutated(&helper.effects, &helper.params, module, visited_calls, mutated);
            }
            return;
        }
        if let Some(act) = module.actions.iter().find(|a| a.name == target) {
            if visited_calls.insert(format!("a:{target}")) {
                self.collect_instrs_mutated(&act.effects, &act.params, module, visited_calls, mutated);
            }
            return;
        }
        // Opaque external call: mark any record arguments passed as mutated
        for arg in args {
            let base = arg.trim().split('.').next().unwrap_or(arg.trim());
            if let Some(&ty) = caller_param_types.get(base) {
                if let Some(fields) = self.records.get(ty) {
                    for f in fields {
                        let sym = format!("{}_{}", ty.to_lowercase(), f.name);
                        if self.state_var_map.contains_key(&sym) {
                            mutated.insert(sym);
                        }
                    }
                }
            }
        }
    }

    pub fn collect_mutated_symbols(&self, module: &ZirModule) -> BTreeSet<String> {
        let mut mutated = BTreeSet::new();
        for action in &module.actions {
            mutated.extend(self.collect_action_mutated_symbols(action, module));
        }
        mutated
    }

    pub fn expr_references_any(
        &self,
        cond: &str,
        param_types: &BTreeMap<&str, &str>,
        forbidden: &BTreeSet<String>,
    ) -> bool {
        let Some(ast) = parse_expr(cond) else {
            return true;
        };
        self.ast_references_any(&ast, param_types, forbidden)
    }

    fn ast_references_any(
        &self,
        ast: &ExprAst,
        param_types: &BTreeMap<&str, &str>,
        forbidden: &BTreeSet<String>,
    ) -> bool {
        match ast {
            ExprAst::Ident(name) => {
                if param_types.contains_key(name.as_str()) {
                    return false;
                }
                if let Some(sym) = self.alias_to_sym.get(name) {
                    if forbidden.contains(sym) {
                        return true;
                    }
                }
                if let Some(role_target) = self.roles.get(name) {
                    return self.expr_references_any(role_target, param_types, forbidden);
                }
                false
            }
            ExprAst::FieldAccess { .. } => {
                if let Some(dotted) = as_dotted_name(ast) {
                    if let Some((sym, _)) = self.resolve_target_sym(&dotted, param_types) {
                        return forbidden.contains(&sym);
                    }
                    if let Some(sym) = self.alias_to_sym.get(&dotted) {
                        return forbidden.contains(sym);
                    }
                }
                if let ExprAst::FieldAccess { base, .. } = ast {
                    self.ast_references_any(base, param_types, forbidden)
                } else {
                    false
                }
            }
            ExprAst::Index { base, index } => {
                self.ast_references_any(base, param_types, forbidden)
                    || self.ast_references_any(index, param_types, forbidden)
            }
            ExprAst::Unary { expr, .. } | ExprAst::Old(expr) => {
                self.ast_references_any(expr, param_types, forbidden)
            }
            ExprAst::Binary { left, right, .. } => {
                self.ast_references_any(left, param_types, forbidden)
                    || self.ast_references_any(right, param_types, forbidden)
            }
            ExprAst::Call { args, .. } => args
                .iter()
                .any(|a| self.ast_references_any(a, param_types, forbidden)),
            ExprAst::DictLiteral(entries) => entries.iter().any(|(k, v)| {
                self.ast_references_any(k, param_types, forbidden)
                    || self.ast_references_any(v, param_types, forbidden)
            }),
            _ => false,
        }
    }

    pub fn collect_expr_symbols(
        &self,
        cond: &str,
        param_types: &BTreeMap<&str, &str>,
    ) -> Option<BTreeSet<String>> {
        let ast = parse_expr(cond)?;
        let mut out = BTreeSet::new();
        self.collect_ast_symbols(&ast, param_types, &mut out);
        Some(out)
    }

    fn collect_ast_symbols(
        &self,
        ast: &ExprAst,
        param_types: &BTreeMap<&str, &str>,
        out: &mut BTreeSet<String>,
    ) {
        match ast {
            ExprAst::Ident(name) => {
                if let Some(sym) = self.alias_to_sym.get(name) {
                    out.insert(sym.clone());
                } else if let Some(role_target) = self.roles.get(name) {
                    if let Some(sub) = self.collect_expr_symbols(role_target, param_types) {
                        out.extend(sub);
                    }
                }
            }
            ExprAst::FieldAccess { base, .. } => {
                if let Some(dotted) = as_dotted_name(ast) {
                    if let Some((sym, _)) = self.resolve_target_sym(&dotted, param_types) {
                        out.insert(sym);
                        return;
                    }
                    if let Some(sym) = self.alias_to_sym.get(&dotted) {
                        out.insert(sym.clone());
                        return;
                    }
                }
                self.collect_ast_symbols(base, param_types, out);
            }
            ExprAst::Index { base, index } => {
                self.collect_ast_symbols(base, param_types, out);
                self.collect_ast_symbols(index, param_types, out);
            }
            ExprAst::Unary { expr, .. } | ExprAst::Old(expr) => {
                self.collect_ast_symbols(expr, param_types, out);
            }
            ExprAst::Binary { left, right, .. } => {
                self.collect_ast_symbols(left, param_types, out);
                self.collect_ast_symbols(right, param_types, out);
            }
            ExprAst::Call { args, .. } => {
                for a in args {
                    self.collect_ast_symbols(a, param_types, out);
                }
            }
            ExprAst::DictLiteral(entries) => {
                for (k, v) in entries {
                    self.collect_ast_symbols(k, param_types, out);
                    self.collect_ast_symbols(v, param_types, out);
                }
            }
            _ => {}
        }
    }
}

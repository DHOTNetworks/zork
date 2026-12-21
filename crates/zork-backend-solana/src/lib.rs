//! Direct Solana SBF LLVM IR, Rust SBF crate, and IDL JSON code generator (MIR -> SBF/LLVM IR/IDL).

use std::collections::{BTreeMap, BTreeSet};
use zork_ir::mir::{MirBinOp, MirBlock, MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};
use zork_ir::ZirModule;

/// Deterministic 128-bit dual-hash key (matches the runtime helper emitted in SBF Rust code).
/// Combines FNV-1a (low 64 bits) with an orthogonal SplitMix/golden-ratio mix (high 64 bits).
/// Always sets the lowest bit to 1 so keys are never equal to the empty-slot sentinel `0u128`.
fn const_hash_key_128(s: &str) -> u128 {
    let mut lo: u64 = 0xcbf29ce484222325;
    let mut hi: u64 = 0x84222325cbf29ce4;
    for b in s.as_bytes() {
        lo ^= *b as u64;
        lo = lo.wrapping_mul(0x100000001b3);
        hi ^= (*b as u64).wrapping_add(0x9e3779b97f4a7c15);
        hi = hi.rotate_left(13).wrapping_mul(0xbf58476d1ce4e5b9);
    }
    hi ^= lo.rotate_right(17);
    hi = hi.wrapping_mul(0x94d049bb133111eb);
    (((hi as u128) << 64) | (lo as u128)) | 1
}

fn parse_u128_lit(s: &str) -> u128 {
    let trimmed = s.trim();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).unwrap_or_else(|_| const_hash_key_128(trimmed))
    } else if let Ok(v) = trimmed.parse::<u128>() {
        v
    } else {
        const_hash_key_128(trimmed)
    }
}

fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    match out.as_str() {
        "as" | "async" | "await" | "break" | "const" | "continue" | "crate" | "dyn"
        | "else" | "enum" | "extern" | "false" | "fn" | "for" | "if" | "impl" | "in"
        | "let" | "loop" | "match" | "mod" | "move" | "mut" | "pub" | "ref" | "return"
        | "self" | "Self" | "static" | "struct" | "super" | "trait" | "true" | "type"
        | "unsafe" | "use" | "where" | "while" | "data" | "data_len" | "accts" | "num_accts"
        | "ix_data" | "ix_len" | "caller" | "has_signer" | "input" | "key" | "val" => {
            format!("z_{out}")
        }
        _ => out,
    }
}

fn build_record_param_map(func: &MirFunction) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, ty, _) in &func.params {
        if let MirType::Record(rec_name) = ty {
            map.insert(name.clone(), rec_name.clone());
        }
    }
    map
}

fn collect_local_vars(func: &MirFunction) -> BTreeSet<String> {
    let mut locals = BTreeSet::new();
    for (name, _, _) in &func.params {
        locals.insert(name.clone());
    }
    for bb in &func.blocks {
        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Assign {
                    target: MirValue::Local(name),
                    ..
                } => {
                    locals.insert(name.clone());
                }
                MirStmt::CheckedBinOp { dst, .. } => {
                    locals.insert(dst.clone());
                }
                _ => {}
            }
        }
    }
    locals
}

fn canonical_field_key(base: &str, field: &str, record_types: &BTreeMap<String, String>) -> u128 {
    let canonical_base = record_types.get(base).map(String::as_str).unwrap_or(base);
    const_hash_key_128(&format!("{canonical_base}.{field}"))
}

fn emit_rust_key_expr(
    val: &MirValue,
    record_types: &BTreeMap<String, String>,
    locals: &BTreeSet<String>,
) -> String {
    match val {
        MirValue::Field { base, field } => {
            let fkey = canonical_field_key(base, field, record_types);
            if record_types.contains_key(base) && locals.contains(base) {
                let id_var = sanitize_ident(base);
                format!("hash_combine_128(0x{fkey:032x}u128, {id_var})")
            } else {
                format!("hash_combine_128(0x{fkey:032x}u128, 0u128)")
            }
        }
        MirValue::Index { base, index } => {
            let base_key = emit_rust_key_expr(base, record_types, locals);
            let idx_expr = emit_rust_value(index, record_types, locals);
            format!("hash_combine_128({base_key}, {idx_expr})")
        }
        MirValue::Local(name) => {
            let lkey = const_hash_key_128(&format!("local.{name}"));
            if locals.contains(name) {
                let v = sanitize_ident(name);
                format!("hash_combine_128(0x{lkey:032x}u128, {v})")
            } else {
                format!("0x{lkey:032x}u128")
            }
        }
        MirValue::Caller => "hash_combine_128(0x4341_4c4c_4552_0001_4341_4c4c_4552_0001u128, caller)".into(),
        MirValue::Owner => "OWNER_KEY".into(),
        other => {
            let e = emit_rust_value(other, record_types, locals);
            format!("hash_combine_128(0x5641_4c5f_4b45_5901_5641_4c5f_4b45_5901u128, {e})")
        }
    }
}

fn emit_rust_res_key_expr(
    val: &MirValue,
    record_types: &BTreeMap<String, String>,
    locals: &BTreeSet<String>,
) -> String {
    match val {
        MirValue::Local(name) if record_types.contains_key(name) && locals.contains(name) => {
            // Fallback for hand-constructed MIR that passes a bare Record local
            // without going through `lower_contract_to_mir` (which resolves the real field).
            let fkey = canonical_field_key(name, "amount", record_types);
            let id_var = sanitize_ident(name);
            format!("hash_combine_128(0x{fkey:032x}u128, {id_var})")
        }
        _ => emit_rust_key_expr(val, record_types, locals),
    }
}

fn emit_rust_value(
    val: &MirValue,
    record_types: &BTreeMap<String, String>,
    locals: &BTreeSet<String>,
) -> String {
    match val {
        MirValue::Bool(true) => "1u128".into(),
        MirValue::Bool(false) => "0u128".into(),
        MirValue::Int(s) => format!("{}u128", parse_u128_lit(s)),
        MirValue::Str(s) => format!("0x{:032x}u128", const_hash_key_128(s)),
        MirValue::Caller => "caller".into(),
        MirValue::Owner => "kv_get(data, data_len, OWNER_KEY)".into(),
        MirValue::Local(name) => {
            if locals.contains(name) {
                sanitize_ident(name)
            } else {
                let key = const_hash_key_128(&format!("local.{name}"));
                format!("kv_get(data, data_len, 0x{key:032x}u128)")
            }
        }
        MirValue::Field { .. } | MirValue::Index { .. } => {
            let key = emit_rust_key_expr(val, record_types, locals);
            format!("kv_get(data, data_len, {key})")
        }
        MirValue::MapLiteral(_) => "0u128".into(),
        MirValue::Not(inner) => {
            let e = emit_rust_value(inner, record_types, locals);
            format!("(if ({e}) == 0 {{ 1u128 }} else {{ 0u128 }})")
        }
        MirValue::Binary { op, lhs, rhs } => {
            let l = emit_rust_value(lhs, record_types, locals);
            let r = emit_rust_value(rhs, record_types, locals);
            match op {
                MirBinOp::Add => format!("({l}).wrapping_add({r})"),
                MirBinOp::Sub => format!("({l}).wrapping_sub({r})"),
                MirBinOp::Mul => format!("({l}).wrapping_mul({r})"),
                MirBinOp::Div => format!("({{ let _r = ({r}); if _r == 0 {{ return 6; }} ({l}) / _r }})"),
                MirBinOp::Rem => format!("({{ let _r = ({r}); if _r == 0 {{ return 6; }} ({l}) % _r }})"),
                MirBinOp::Eq => format!("(if ({l}) == ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::NotEq => format!("(if ({l}) != ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::Lt => format!("(if ({l}) < ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::LtEq => format!("(if ({l}) <= ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::Gt => format!("(if ({l}) > ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::GtEq => format!("(if ({l}) >= ({r}) {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::And => format!("(if ({l}) != 0 && ({r}) != 0 {{ 1u128 }} else {{ 0u128 }})"),
                MirBinOp::Or => format!("(if ({l}) != 0 || ({r}) != 0 {{ 1u128 }} else {{ 0u128 }})"),
            }
        }
    }
}

fn emit_rust_stmt(
    out: &mut String,
    stmt: &MirStmt,
    record_types: &BTreeMap<String, String>,
    locals: &BTreeSet<String>,
) {
    match stmt {
        MirStmt::Require { cond, .. } => {
            let c = emit_rust_value(cond, record_types, locals);
            out.push_str(&format!("                if ({c}) == 0 {{ return 10; }}\n"));
        }
        MirStmt::Assign { target, value } => {
            if let MirValue::MapLiteral(entries) = value {
                let base_key = emit_rust_key_expr(target, record_types, locals);
                out.push_str(&format!("                let _map_base = {base_key};\n"));
                for (k, v) in entries {
                    let ke = emit_rust_value(k, record_types, locals);
                    let ve = emit_rust_value(v, record_types, locals);
                    out.push_str(&format!(
                        "                {{ let _rc = kv_set(data, data_len, hash_combine_128(_map_base, {ke}), {ve}); if _rc != 0 {{ return _rc; }} }}\n"
                    ));
                }
            } else if let MirValue::Local(name) = target {
                let ident = sanitize_ident(name);
                let ve = emit_rust_value(value, record_types, locals);
                if locals.contains(name) {
                    out.push_str(&format!("                {ident} = {ve};\n"));
                } else {
                    let key = const_hash_key_128(&format!("local.{name}"));
                    out.push_str(&format!(
                        "                {{ let _rc = kv_set(data, data_len, 0x{key:032x}u128, {ve}); if _rc != 0 {{ return _rc; }} }}\n"
                    ));
                }
            } else {
                let key = emit_rust_key_expr(target, record_types, locals);
                let ve = emit_rust_value(value, record_types, locals);
                out.push_str(&format!(
                    "                {{ let _rc = kv_set(data, data_len, {key}, {ve}); if _rc != 0 {{ return _rc; }} }}\n"
                ));
            }
        }
        MirStmt::CheckedBinOp { dst, op, lhs, rhs, .. } => {
            let ident = sanitize_ident(dst);
            let l = emit_rust_value(lhs, record_types, locals);
            let r = emit_rust_value(rhs, record_types, locals);
            let expr = match op {
                MirBinOp::Add => format!("match ({l}).checked_add({r}) {{ Some(v) => v, None => return 11 }}"),
                MirBinOp::Sub => format!("match ({l}).checked_sub({r}) {{ Some(v) => v, None => return 11 }}"),
                MirBinOp::Mul => format!("match ({l}).checked_mul({r}) {{ Some(v) => v, None => return 11 }}"),
                MirBinOp::Div => format!("match ({l}).checked_div({r}) {{ Some(v) => v, None => return 11 }}"),
                MirBinOp::Rem => format!("match ({l}).checked_rem({r}) {{ Some(v) => v, None => return 11 }}"),
                MirBinOp::Eq => format!("if ({l}) == ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::NotEq => format!("if ({l}) != ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::Lt => format!("if ({l}) < ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::LtEq => format!("if ({l}) <= ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::Gt => format!("if ({l}) > ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::GtEq => format!("if ({l}) >= ({r}) {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::And => format!("if ({l}) != 0 && ({r}) != 0 {{ 1u128 }} else {{ 0u128 }}"),
                MirBinOp::Or => format!("if ({l}) != 0 || ({r}) != 0 {{ 1u128 }} else {{ 0u128 }}"),
            };
            out.push_str(&format!("                {ident} = {expr};\n"));
        }
        MirStmt::Transfer { amount, from, to } => {
            let amt = emit_rust_value(amount, record_types, locals);
            let fkey = emit_rust_res_key_expr(from, record_types, locals);
            let tkey = emit_rust_res_key_expr(to, record_types, locals);
            out.push_str("                {\n");
            out.push_str(&format!("                    let _amt = {amt};\n"));
            out.push_str(&format!("                    let _fk = {fkey};\n"));
            out.push_str(&format!("                    let _tk = {tkey};\n"));
            out.push_str("                    if _fk != _tk {\n");
            out.push_str("                        let _fb = kv_get(data, data_len, _fk);\n");
            out.push_str("                        let _nfb = match _fb.checked_sub(_amt) { Some(v) => v, None => return 11 };\n");
            out.push_str("                        let _tb = kv_get(data, data_len, _tk);\n");
            out.push_str("                        let _ntb = match _tb.checked_add(_amt) { Some(v) => v, None => return 11 };\n");
            out.push_str("                        let _rc1 = kv_set(data, data_len, _fk, _nfb); if _rc1 != 0 { return _rc1; }\n");
            out.push_str("                        let _rc2 = kv_set(data, data_len, _tk, _ntb); if _rc2 != 0 { return _rc2; }\n");
            out.push_str("                    }\n");
            out.push_str("                }\n");
        }
        MirStmt::Mint { amount, to } => {
            let amt = emit_rust_value(amount, record_types, locals);
            let tkey = emit_rust_res_key_expr(to, record_types, locals);
            out.push_str("                {\n");
            out.push_str(&format!("                    let _amt = {amt};\n"));
            out.push_str(&format!("                    let _tk = {tkey};\n"));
            out.push_str("                    let _tb = kv_get(data, data_len, _tk);\n");
            out.push_str("                    let _ntb = match _tb.checked_add(_amt) { Some(v) => v, None => return 11 };\n");
            out.push_str("                    let _rc = kv_set(data, data_len, _tk, _ntb); if _rc != 0 { return _rc; }\n");
            out.push_str("                }\n");
        }
        MirStmt::Burn { amount, from } => {
            let amt = emit_rust_value(amount, record_types, locals);
            let fkey = emit_rust_res_key_expr(from, record_types, locals);
            out.push_str("                {\n");
            out.push_str(&format!("                    let _amt = {amt};\n"));
            out.push_str(&format!("                    let _fk = {fkey};\n"));
            out.push_str("                    let _fb = kv_get(data, data_len, _fk);\n");
            out.push_str("                    let _nfb = match _fb.checked_sub(_amt) { Some(v) => v, None => return 11 };\n");
            out.push_str("                    let _rc = kv_set(data, data_len, _fk, _nfb); if _rc != 0 { return _rc; }\n");
            out.push_str("                }\n");
        }
        MirStmt::Create { type_name } => {
            let ckey = const_hash_key_128(&format!("__count.{type_name}"));
            out.push_str(&format!(
                "                {{ let _c = kv_get(data, data_len, 0x{ckey:032x}u128).wrapping_add(1); let _rc = kv_set(data, data_len, 0x{ckey:032x}u128, _c); if _rc != 0 {{ return _rc; }} }}\n"
            ));
        }
        MirStmt::Destroy { target } => {
            let tkey = emit_rust_key_expr(target, record_types, locals);
            out.push_str(&format!(
                "                {{ let _rc = kv_set(data, data_len, {tkey}, 0u128); if _rc != 0 {{ return _rc; }} }}\n"
            ));
        }
        MirStmt::Emit { event_name, .. } => {
            out.push_str(&format!("                sol_log_bytes(b\"{event_name}\");\n"));
        }
        MirStmt::ExternalCall { target, .. } => {
            out.push_str(&format!("                // external CPI call: {target}\n"));
        }
    }
}

fn emit_rust_function(out: &mut String, fn_sym: &str, func: &MirFunction, is_init: bool) {
    let record_types = build_record_param_map(func);
    let locals = collect_local_vars(func);

    out.push_str(&format!(
        "#[allow(unused_variables, unused_mut, unused_assignments, dead_code, unused_parens)]\n\
         unsafe fn {fn_sym}(\n\
         \x20   data: *mut u8,\n\
         \x20   data_len: usize,\n\
         \x20   ix_data: *const u8,\n\
         \x20   ix_len: usize,\n\
         \x20   caller: u128,\n\
         \x20   has_signer: bool,\n\
         ) -> u64 {{\n"
    ));

    // Bind function parameters from instruction_data[1..] (16-byte LE u128 each, default 0)
    // before auth checks so expressions like `by config.owner` can read record ID params.
    let param_names: BTreeSet<String> = func.params.iter().map(|(n, _, _)| n.clone()).collect();
    for (idx, (name, _, _)) in func.params.iter().enumerate() {
        let ident = sanitize_ident(name);
        out.push_str(&format!(
            "    let mut {ident}: u128 = read_arg_u128(ix_data, ix_len, {idx});\n"
        ));
    }

    if is_init {
        out.push_str("    if kv_get(data, data_len, INIT_KEY) != 0 { return 5; }\n");
        out.push_str("    { let _rc = kv_set(data, data_len, OWNER_KEY, caller); if _rc != 0 { return _rc; } }\n");
    } else if let Some(auth) = &func.auth_check {
        match auth {
            MirValue::Bool(true) => {
                out.push_str("    // auth: anyone (permissionless)\n");
            }
            MirValue::Caller => {
                out.push_str("    if !has_signer { return 13; }\n");
            }
            MirValue::Owner => {
                out.push_str("    if !has_signer || caller != kv_get(data, data_len, OWNER_KEY) { return 13; }\n");
            }
            other => {
                let expected = emit_rust_value(other, &record_types, &locals);
                out.push_str("    if !has_signer { return 13; }\n");
                out.push_str(&format!("    if caller != ({expected}) {{ return 13; }}\n"));
            }
        }
    }

    // Declare non-param locals initialized to 0
    for name in &locals {
        if !param_names.contains(name) {
            let ident = sanitize_ident(name);
            out.push_str(&format!("    let mut {ident}: u128 = 0;\n"));
        }
    }

    // Multi-block CFG state machine
    let blocks: &[MirBlock] = &func.blocks;
    if blocks.is_empty() {
        if is_init {
            out.push_str("    { let _rc = kv_set(data, data_len, INIT_KEY, 1u128); if _rc != 0 { return _rc; } }\n");
        }
        out.push_str("    0\n}\n\n");
        return;
    }

    out.push_str("    let mut _bb: usize = 0;\n");
    out.push_str("    loop {\n");
    out.push_str("        match _bb {\n");
    for bb in blocks {
        out.push_str(&format!("            {} => {{\n", bb.id));
        for stmt in &bb.stmts {
            emit_rust_stmt(out, stmt, &record_types, &locals);
        }
        match &bb.terminator {
            MirTerminator::Return(Some(val)) => {
                let ve = emit_rust_value(val, &record_types, &locals);
                out.push_str(&format!("                let _ret = {ve};\n"));
                if is_init {
                    out.push_str("                { let _rc = kv_set(data, data_len, INIT_KEY, 1u128); if _rc != 0 { return _rc; } }\n");
                }
                out.push_str("                set_return_u128(_ret);\n");
                out.push_str("                return 0;\n");
            }
            MirTerminator::Return(None) => {
                if is_init {
                    out.push_str("                { let _rc = kv_set(data, data_len, INIT_KEY, 1u128); if _rc != 0 { return _rc; } }\n");
                }
                out.push_str("                return 0;\n");
            }
            MirTerminator::Jump(next) => {
                out.push_str(&format!("                _bb = {next};\n"));
            }
            MirTerminator::Branch { cond, then_bb, else_bb } => {
                let ce = emit_rust_value(cond, &record_types, &locals);
                out.push_str(&format!(
                    "                _bb = if ({ce}) != 0 {{ {then_bb} }} else {{ {else_bb} }};\n"
                ));
            }
            MirTerminator::Revert(_) => {
                out.push_str("                return 12;\n");
            }
        }
        out.push_str("            }\n");
    }
    out.push_str("            _ => return 14,\n");
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("}\n\n");
}

struct LlvmLowerCtx {
    tmp_counter: usize,
    record_types: BTreeMap<String, String>,
    locals: BTreeMap<String, String>,
    event_globals: BTreeMap<String, (String, usize)>,
}

impl LlvmLowerCtx {
    fn new(func: &MirFunction) -> Self {
        Self {
            tmp_counter: 0,
            record_types: build_record_param_map(func),
            locals: BTreeMap::new(),
            event_globals: BTreeMap::new(),
        }
    }

    fn fresh(&mut self, prefix: &str) -> String {
        let id = self.tmp_counter;
        self.tmp_counter += 1;
        format!("%{prefix}_{id}")
    }

    fn lower_key(&mut self, out: &mut String, val: &MirValue) -> String {
        match val {
            MirValue::Field { base, field } => {
                let fkey = canonical_field_key(base, field, &self.record_types);
                if self.record_types.contains_key(base) {
                    let id_reg = self.lower_val(out, &MirValue::Local(base.clone()));
                    let dst = self.fresh("fkey");
                    out.push_str(&format!(
                        "  {dst} = call i128 @zork_hash_combine(i128 {fkey}, i128 {id_reg})\n"
                    ));
                    dst
                } else {
                    format!("{fkey}")
                }
            }
            MirValue::Index { base, index } => {
                let bkey = self.lower_key(out, base);
                let idx_reg = self.lower_val(out, index);
                let dst = self.fresh("ikey");
                out.push_str(&format!(
                    "  {dst} = call i128 @zork_hash_combine(i128 {bkey}, i128 {idx_reg})\n"
                ));
                dst
            }
            MirValue::Local(n) => format!("{}", const_hash_key_128(&format!("local.{n}"))),
            MirValue::Owner => format!("{}", const_hash_key_128("ZORKOWNS")),
            MirValue::Caller => format!("{}", const_hash_key_128("ZORKCALLER")),
            other => {
                let v = self.lower_val(out, other);
                let dst = self.fresh("vkey");
                out.push_str(&format!(
                    "  {dst} = call i128 @zork_hash_combine(i128 {}, i128 {v})\n",
                    const_hash_key_128("ZORKKEY")
                ));
                dst
            }
        }
    }

    fn lower_val(&mut self, out: &mut String, val: &MirValue) -> String {
        match val {
            MirValue::Bool(true) => "1".into(),
            MirValue::Bool(false) => "0".into(),
            MirValue::Int(s) => format!("{}", parse_u128_lit(s)),
            MirValue::Str(s) => format!("{}", const_hash_key_128(s)),
            MirValue::Caller => {
                let dst = self.fresh("caller");
                out.push_str(&format!("  {dst} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {})\n", const_hash_key_128("ZORKCALLER")));
                dst
            }
            MirValue::Owner => {
                let dst = self.fresh("owner");
                out.push_str(&format!("  {dst} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {})\n", const_hash_key_128("ZORKOWNS")));
                dst
            }
            MirValue::Local(name) => {
                if let Some(reg) = self.locals.get(name) {
                    reg.clone()
                } else {
                    let key = const_hash_key_128(&format!("local.{name}"));
                    let dst = self.fresh("loc");
                    out.push_str(&format!("  {dst} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {key})\n"));
                    dst
                }
            }
            MirValue::Field { .. } | MirValue::Index { .. } => {
                let key = self.lower_key(out, val);
                let dst = self.fresh("fld");
                out.push_str(&format!("  {dst} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {key})\n"));
                dst
            }
            MirValue::MapLiteral(_) => "0".into(),
            MirValue::Not(inner) => {
                let v = self.lower_val(out, inner);
                let cmp = self.fresh("not_cmp");
                let dst = self.fresh("not");
                out.push_str(&format!("  {cmp} = icmp eq i128 {v}, 0\n"));
                out.push_str(&format!("  {dst} = zext i1 {cmp} to i128\n"));
                dst
            }
            MirValue::Binary { op, lhs, rhs } => {
                let l = self.lower_val(out, lhs);
                let r = self.lower_val(out, rhs);
                let dst = self.fresh("bin");
                match op {
                    MirBinOp::Add => out.push_str(&format!("  {dst} = add i128 {l}, {r}\n")),
                    MirBinOp::Sub => out.push_str(&format!("  {dst} = sub i128 {l}, {r}\n")),
                    MirBinOp::Mul => out.push_str(&format!("  {dst} = mul i128 {l}, {r}\n")),
                    MirBinOp::Div => out.push_str(&format!("  {dst} = udiv i128 {l}, {r}\n")),
                    MirBinOp::Rem => out.push_str(&format!("  {dst} = urem i128 {l}, {r}\n")),
                    MirBinOp::And => out.push_str(&format!("  {dst} = and i128 {l}, {r}\n")),
                    MirBinOp::Or => out.push_str(&format!("  {dst} = or i128 {l}, {r}\n")),
                    MirBinOp::Eq | MirBinOp::NotEq | MirBinOp::Lt | MirBinOp::LtEq | MirBinOp::Gt | MirBinOp::GtEq => {
                        let pred = match op {
                            MirBinOp::Eq => "eq",
                            MirBinOp::NotEq => "ne",
                            MirBinOp::Lt => "ult",
                            MirBinOp::LtEq => "ule",
                            MirBinOp::Gt => "ugt",
                            MirBinOp::GtEq => "uge",
                            _ => unreachable!(),
                        };
                        let cmp = self.fresh("cmp");
                        out.push_str(&format!("  {cmp} = icmp {pred} i128 {l}, {r}\n"));
                        out.push_str(&format!("  {dst} = zext i1 {cmp} to i128\n"));
                    }
                }
                dst
            }
        }
    }

    fn lower_stmt(&mut self, out: &mut String, stmt: &MirStmt) {
        match stmt {
            MirStmt::Require { cond, .. } => {
                let cv = self.lower_val(out, cond);
                let ok = self.fresh("req_ok");
                let ok_lbl = format!("req_pass_{}", self.tmp_counter);
                let fail_lbl = format!("req_fail_{}", self.tmp_counter);
                self.tmp_counter += 1;
                out.push_str(&format!("  {ok} = icmp ne i128 {cv}, 0\n"));
                out.push_str(&format!("  br i1 {ok}, label %{ok_lbl}, label %{fail_lbl}\n"));
                out.push_str(&format!("{fail_lbl}:\n  ret i64 10\n"));
                out.push_str(&format!("{ok_lbl}:\n"));
            }
            MirStmt::Assign { target, value } => {
                if let MirValue::MapLiteral(entries) = value {
                    let base = self.lower_key(out, target);
                    for (k, v) in entries {
                        let kv = self.lower_val(out, k);
                        let vv = self.lower_val(out, v);
                        let key_reg = self.fresh("mkey");
                        let rc = self.fresh("rc");
                        out.push_str(&format!(
                            "  {key_reg} = call i128 @zork_hash_combine(i128 {base}, i128 {kv})\n"
                        ));
                        out.push_str(&format!(
                            "  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {key_reg}, i128 {vv})\n"
                        ));
                    }
                } else {
                    let vv = self.lower_val(out, value);
                    let key = self.lower_key(out, target);
                    let rc = self.fresh("rc");
                    out.push_str(&format!(
                        "  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {key}, i128 {vv})\n"
                    ));
                    if let MirValue::Local(name) = target {
                        self.locals.insert(name.clone(), vv);
                    }
                }
            }
            MirStmt::CheckedBinOp { dst, op, lhs, rhs, .. } => {
                let l = self.lower_val(out, lhs);
                let r = self.lower_val(out, rhs);
                let res = self.fresh("chk_res");
                match op {
                    MirBinOp::Add | MirBinOp::Sub | MirBinOp::Mul => {
                        let intr = match op {
                            MirBinOp::Add => "llvm.uadd.with.overflow.i128",
                            MirBinOp::Sub => "llvm.usub.with.overflow.i128",
                            MirBinOp::Mul => "llvm.umul.with.overflow.i128",
                            _ => unreachable!(),
                        };
                        let pair = self.fresh("ov_pair");
                        let ov = self.fresh("ov_flag");
                        let ok_lbl = format!("chk_ok_{}", self.tmp_counter);
                        let fail_lbl = format!("chk_ov_{}", self.tmp_counter);
                        self.tmp_counter += 1;
                        out.push_str(&format!("  {pair} = call {{ i128, i1 }} @{intr}(i128 {l}, i128 {r})\n"));
                        out.push_str(&format!("  {res} = extractvalue {{ i128, i1 }} {pair}, 0\n"));
                        out.push_str(&format!("  {ov} = extractvalue {{ i128, i1 }} {pair}, 1\n"));
                        out.push_str(&format!("  br i1 {ov}, label %{fail_lbl}, label %{ok_lbl}\n"));
                        out.push_str(&format!("{fail_lbl}:\n  ret i64 11\n"));
                        out.push_str(&format!("{ok_lbl}:\n"));
                    }
                    MirBinOp::Div | MirBinOp::Rem => {
                        let nz = self.fresh("nz");
                        let ok_lbl = format!("div_ok_{}", self.tmp_counter);
                        let fail_lbl = format!("div_zero_{}", self.tmp_counter);
                        self.tmp_counter += 1;
                        out.push_str(&format!("  {nz} = icmp ne i128 {r}, 0\n"));
                        out.push_str(&format!("  br i1 {nz}, label %{ok_lbl}, label %{fail_lbl}\n"));
                        out.push_str(&format!("{fail_lbl}:\n  ret i64 11\n"));
                        out.push_str(&format!("{ok_lbl}:\n"));
                        let inst = if *op == MirBinOp::Div { "udiv" } else { "urem" };
                        out.push_str(&format!("  {res} = {inst} i128 {l}, {r}\n"));
                    }
                    _ => {
                        let v = self.lower_val(
                            out,
                            &MirValue::Binary {
                                op: *op,
                                lhs: Box::new(lhs.clone()),
                                rhs: Box::new(rhs.clone()),
                            },
                        );
                        out.push_str(&format!("  {res} = add i128 {v}, 0\n"));
                    }
                }
                self.locals.insert(dst.clone(), res);
            }
            MirStmt::Mint { amount, to } => {
                let amt = self.lower_val(out, amount);
                let tk = self.lower_key(out, to);
                let cur = self.fresh("bal");
                let pair = self.fresh("mint_ov");
                let next = self.fresh("mint_next");
                let ov = self.fresh("mint_flag");
                let ok_lbl = format!("mint_ok_{}", self.tmp_counter);
                let fail_lbl = format!("mint_err_{}", self.tmp_counter);
                self.tmp_counter += 1;
                out.push_str(&format!("  {cur} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {tk})\n"));
                out.push_str(&format!("  {pair} = call {{ i128, i1 }} @llvm.uadd.with.overflow.i128(i128 {cur}, i128 {amt})\n"));
                out.push_str(&format!("  {next} = extractvalue {{ i128, i1 }} {pair}, 0\n"));
                out.push_str(&format!("  {ov} = extractvalue {{ i128, i1 }} {pair}, 1\n"));
                out.push_str(&format!("  br i1 {ov}, label %{fail_lbl}, label %{ok_lbl}\n"));
                out.push_str(&format!("{fail_lbl}:\n  ret i64 11\n"));
                out.push_str(&format!("{ok_lbl}:\n"));
                let rc = self.fresh("rc");
                out.push_str(&format!("  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {tk}, i128 {next})\n"));
            }
            MirStmt::Burn { amount, from } => {
                let amt = self.lower_val(out, amount);
                let fk = self.lower_key(out, from);
                let cur = self.fresh("bal");
                let pair = self.fresh("burn_ov");
                let next = self.fresh("burn_next");
                let ov = self.fresh("burn_flag");
                let ok_lbl = format!("burn_ok_{}", self.tmp_counter);
                let fail_lbl = format!("burn_err_{}", self.tmp_counter);
                self.tmp_counter += 1;
                out.push_str(&format!("  {cur} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {fk})\n"));
                out.push_str(&format!("  {pair} = call {{ i128, i1 }} @llvm.usub.with.overflow.i128(i128 {cur}, i128 {amt})\n"));
                out.push_str(&format!("  {next} = extractvalue {{ i128, i1 }} {pair}, 0\n"));
                out.push_str(&format!("  {ov} = extractvalue {{ i128, i1 }} {pair}, 1\n"));
                out.push_str(&format!("  br i1 {ov}, label %{fail_lbl}, label %{ok_lbl}\n"));
                out.push_str(&format!("{fail_lbl}:\n  ret i64 11\n"));
                out.push_str(&format!("{ok_lbl}:\n"));
                let rc = self.fresh("rc");
                out.push_str(&format!("  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {fk}, i128 {next})\n"));
            }
            MirStmt::Transfer { amount, from, to } => {
                let amt = self.lower_val(out, amount);
                let fk = self.lower_key(out, from);
                let tk = self.lower_key(out, to);
                let fcur = self.fresh("fbal");
                let fpair = self.fresh("tr_sub");
                let fnext = self.fresh("fnext");
                let fov = self.fresh("fov");
                let tcur = self.fresh("tbal");
                let tpair = self.fresh("tr_add");
                let tnext = self.fresh("tnext");
                let tov = self.fresh("tov");
                let mid_lbl = format!("tr_mid_{}", self.tmp_counter);
                let ok_lbl = format!("tr_ok_{}", self.tmp_counter);
                let fail_lbl = format!("tr_err_{}", self.tmp_counter);
                self.tmp_counter += 1;
                out.push_str(&format!("  {fcur} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {fk})\n"));
                out.push_str(&format!("  {fpair} = call {{ i128, i1 }} @llvm.usub.with.overflow.i128(i128 {fcur}, i128 {amt})\n"));
                out.push_str(&format!("  {fnext} = extractvalue {{ i128, i1 }} {fpair}, 0\n"));
                out.push_str(&format!("  {fov} = extractvalue {{ i128, i1 }} {fpair}, 1\n"));
                out.push_str(&format!("  br i1 {fov}, label %{fail_lbl}, label %{mid_lbl}\n"));
                out.push_str(&format!("{mid_lbl}:\n"));
                out.push_str(&format!("  {tcur} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {tk})\n"));
                out.push_str(&format!("  {tpair} = call {{ i128, i1 }} @llvm.uadd.with.overflow.i128(i128 {tcur}, i128 {amt})\n"));
                out.push_str(&format!("  {tnext} = extractvalue {{ i128, i1 }} {tpair}, 0\n"));
                out.push_str(&format!("  {tov} = extractvalue {{ i128, i1 }} {tpair}, 1\n"));
                out.push_str(&format!("  br i1 {tov}, label %{fail_lbl}, label %{ok_lbl}\n"));
                out.push_str(&format!("{fail_lbl}:\n  ret i64 11\n"));
                out.push_str(&format!("{ok_lbl}:\n"));
                let rc1 = self.fresh("rc1");
                let rc2 = self.fresh("rc2");
                out.push_str(&format!("  {rc1} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {fk}, i128 {fnext})\n"));
                out.push_str(&format!("  {rc2} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {tk}, i128 {tnext})\n"));
            }
            MirStmt::Emit { event_name, .. } => {
                if let Some((sym, len)) = self.event_globals.get(event_name) {
                    out.push_str(&format!("  call void @sol_log_(ptr {sym}, i64 {len})\n"));
                } else {
                    out.push_str(&format!("  call void @sol_log_(ptr null, i64 0) ; event {event_name}\n"));
                }
            }
            MirStmt::Destroy { target } => {
                let tk = self.lower_key(out, target);
                let rc = self.fresh("rc");
                out.push_str(&format!("  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {tk}, i128 0)\n"));
            }
            MirStmt::Create { type_name } => {
                let ck = const_hash_key_128(&format!("__count.{type_name}"));
                let cur = self.fresh("cnt");
                let next = self.fresh("cnt_next");
                let rc = self.fresh("rc");
                out.push_str(&format!("  {cur} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {ck})\n"));
                out.push_str(&format!("  {next} = add i128 {cur}, 1\n"));
                out.push_str(&format!("  {rc} = call i64 @zork_kv_set(ptr %data, i64 %data_len, i128 {ck}, i128 {next})\n"));
            }
            MirStmt::ExternalCall { target, .. } => {
                out.push_str(&format!("  ; sol_invoke_signed CPI {target}\n"));
            }
        }
    }
}

/// Lowers a typed `MirModule` into valid Solana SBF LLVM IR (`sbf-solana-solana`).
///
/// NOTE: For full SBPF v3 binary compilation via `cargo-build-sbf` (including
/// complete account deserialization, open-addressed 128-bit KV storage, and
/// `u128` instruction decoding), prefer `emit_sbf_rust_crate`.
pub fn emit_llvm_ir_from_mir(mir: &MirModule) -> String {
    let mut out = String::new();
    out.push_str("; Generated by zorkc for Solana SBF (LLVM IR from MIR)\n");
    out.push_str(&format!("; Contract: {} (version {})\n", mir.name, mir.version));
    out.push_str("target triple = \"sbf-solana-solana\"\n\n");

    // Solana syscall declarations and checked-overflow intrinsics
    out.push_str("declare void @sol_log_(ptr, i64)\n");
    out.push_str("declare void @sol_set_return_data(ptr, i64)\n");
    out.push_str("declare i64 @sol_invoke_signed_c(ptr, ptr, i64, ptr, i64)\n");
    out.push_str("declare { i128, i1 } @llvm.uadd.with.overflow.i128(i128, i128)\n");
    out.push_str("declare { i128, i1 } @llvm.usub.with.overflow.i128(i128, i128)\n");
    out.push_str("declare { i128, i1 } @llvm.umul.with.overflow.i128(i128, i128)\n\n");

    // Self-contained Zork runtime helpers (32-byte open-addressed KV table & 128-bit hash mixer)
    out.push_str(
        r#"define internal i128 @zork_hash_combine(i128 %seed, i128 %val) {
entry:
  %lo0 = trunc i128 %seed to i64
  %hi_shift = lshr i128 %seed, 64
  %hi0 = trunc i128 %hi_shift to i64
  br label %loop

loop:
  %i = phi i64 [ 0, %entry ], [ %i_next, %loop ]
  %lo = phi i64 [ %lo0, %entry ], [ %lo_mul, %loop ]
  %hi = phi i64 [ %hi0, %entry ], [ %hi_mul, %loop ]
  %sh = shl i64 %i, 3
  %sh128 = zext i64 %sh to i128
  %vshr = lshr i128 %val, %sh128
  %b128 = and i128 %vshr, 255
  %b = trunc i128 %b128 to i64
  %lo_xor = xor i64 %lo, %b
  %lo_mul = mul i64 %lo_xor, 1099511628211
  %b_add = add i64 %b, -7046029254386353131
  %hi_xor = xor i64 %hi, %b_add
  %hi_rl1 = shl i64 %hi_xor, 13
  %hi_rl2 = lshr i64 %hi_xor, 51
  %hi_rot = or i64 %hi_rl1, %hi_rl2
  %hi_mul = mul i64 %hi_rot, -4658895280553007687
  %i_next = add i64 %i, 1
  %cond = icmp ult i64 %i_next, 16
  br i1 %cond, label %loop, label %done

done:
  %lo_rr1 = lshr i64 %lo_mul, 17
  %lo_rr2 = shl i64 %lo_mul, 47
  %lo_rr = or i64 %lo_rr1, %lo_rr2
  %hi_f1 = xor i64 %hi_mul, %lo_rr
  %hi_f2 = mul i64 %hi_f1, -7723592293110705685
  %hi_ext = zext i64 %hi_f2 to i128
  %hi_up = shl i128 %hi_ext, 64
  %lo_ext = zext i64 %lo_mul to i128
  %res0 = or i128 %hi_up, %lo_ext
  %res = or i128 %res0, 1
  ret i128 %res
}

define internal i128 @zork_kv_get(ptr %data, i64 %data_len, i128 %key) {
entry:
  %slots = udiv i64 %data_len, 32
  %empty = icmp eq i64 %slots, 0
  br i1 %empty, label %not_found, label %init

init:
  %k = or i128 %key, 1
  %k_lo = trunc i128 %k to i64
  %start = urem i64 %k_lo, %slots
  br label %loop

loop:
  %step = phi i64 [ 0, %init ], [ %step_next, %next ]
  %sum = add i64 %start, %step
  %idx = urem i64 %sum, %slots
  %off = mul i64 %idx, 32
  %kptr = getelementptr i8, ptr %data, i64 %off
  %sk = load i128, ptr %kptr, align 1
  %hit = icmp eq i128 %sk, %k
  br i1 %hit, label %found, label %check_zero

found:
  %voff = add i64 %off, 16
  %vptr = getelementptr i8, ptr %data, i64 %voff
  %val = load i128, ptr %vptr, align 1
  ret i128 %val

check_zero:
  %is_zero = icmp eq i128 %sk, 0
  br i1 %is_zero, label %not_found, label %next

next:
  %step_next = add i64 %step, 1
  %more = icmp ult i64 %step_next, %slots
  br i1 %more, label %loop, label %not_found

not_found:
  ret i128 0
}

define internal i64 @zork_kv_set(ptr %data, i64 %data_len, i128 %key, i128 %val) {
entry:
  %slots = udiv i64 %data_len, 32
  %empty = icmp eq i64 %slots, 0
  br i1 %empty, label %full, label %init

init:
  %k = or i128 %key, 1
  %k_lo = trunc i128 %k to i64
  %start = urem i64 %k_lo, %slots
  br label %loop

loop:
  %step = phi i64 [ 0, %init ], [ %step_next, %next ]
  %sum = add i64 %start, %step
  %idx = urem i64 %sum, %slots
  %off = mul i64 %idx, 32
  %kptr = getelementptr i8, ptr %data, i64 %off
  %sk = load i128, ptr %kptr, align 1
  %hit = icmp eq i128 %sk, %k
  %is_zero = icmp eq i128 %sk, 0
  %slot_ok = or i1 %hit, %is_zero
  br i1 %slot_ok, label %store, label %next

store:
  store i128 %k, ptr %kptr, align 1
  %voff = add i64 %off, 16
  %vptr = getelementptr i8, ptr %data, i64 %voff
  store i128 %val, ptr %vptr, align 1
  ret i64 0

next:
  %step_next = add i64 %step, 1
  %more = icmp ult i64 %step_next, %slots
  br i1 %more, label %loop, label %full

full:
  ret i64 4
}

"#,
    );

    // Emit global string constants for emitted events
    let mut event_globals: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let collect_events = |f: &MirFunction, map: &mut BTreeMap<String, (String, usize)>| {
        for bb in &f.blocks {
            for stmt in &bb.stmts {
                if let MirStmt::Emit { event_name, .. } = stmt {
                    if !map.contains_key(event_name) {
                        let id = map.len();
                        let sym = format!("@.ev_{id}");
                        let len = event_name.len();
                        map.insert(event_name.clone(), (sym, len));
                    }
                }
            }
        }
    };
    if let Some(init) = &mir.init {
        collect_events(init, &mut event_globals);
    }
    for func in &mir.functions {
        collect_events(func, &mut event_globals);
    }
    for (name, (sym, len)) in &event_globals {
        out.push_str(&format!("{sym} = private unnamed_addr constant [{len} x i8] c\"{name}\", align 1\n"));
    }
    if !event_globals.is_empty() {
        out.push('\n');
    }

    if let Some(init) = &mir.init {
        let disc = mir.functions.len();
        let sym = format!("zork_{}_init", mir.name.to_lowercase());
        out.push_str(&format!("; init (entity field defaults, discriminant={disc})\n"));
        out.push_str(&format!(
            "define i64 @{sym}(ptr %accounts, i64 %num_accounts, ptr %data, i64 %data_len) {{\nentry:\n"
        ));
        let mut ctx = LlvmLowerCtx::new(init);
        ctx.event_globals = event_globals.clone();
        for bb in &init.blocks {
            for stmt in &bb.stmts {
                ctx.lower_stmt(&mut out, stmt);
            }
        }
        out.push_str("  ret i64 0\n}\n\n");
    }

    for (idx, func) in mir.functions.iter().enumerate() {
        let sym = format!("zork_{}_{}", mir.name.to_lowercase(), func.name);
        out.push_str(&format!("; action {} (discriminant={})\n", func.name, idx));
        out.push_str(&format!(
            "define i64 @{sym}(ptr %accounts, i64 %num_accounts, ptr %data, i64 %data_len) {{\n"
        ));
        out.push_str("entry:\n");

        // Verify minimum account count
        let min_accounts = func
            .params
            .iter()
            .filter(|(_, ty, _)| matches!(ty, zork_ir::mir::MirType::Record(_)))
            .count() as i64;
        if min_accounts > 0 {
            out.push_str(&format!(
                "  %enough_accts = icmp sge i64 %num_accounts, {min_accounts}\n"
            ));
            out.push_str(&format!("  br i1 %enough_accts, label %auth_{idx}, label %err_accts_{idx}\n"));
            out.push_str(&format!("err_accts_{idx}:\n  ret i64 1\n"));
            out.push_str(&format!("auth_{idx}:\n"));
        }

        let mut ctx = LlvmLowerCtx::new(func);
        ctx.event_globals = event_globals.clone();

        // Auth / signer check
        if let Some(auth) = &func.auth_check {
            match auth {
                MirValue::Bool(true) => {}
                MirValue::Caller => {
                    let caller_key = const_hash_key_128("ZORKCALLER");
                    let cv = ctx.fresh("auth_caller");
                    let ok = ctx.fresh("auth_ok");
                    out.push_str(&format!("  {cv} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {caller_key})\n"));
                    out.push_str(&format!("  {ok} = icmp ne i128 {cv}, 0\n"));
                    out.push_str(&format!("  br i1 {ok}, label %body_{idx}, label %err_auth_{idx}\n"));
                    out.push_str(&format!("err_auth_{idx}:\n  ret i64 13\n"));
                    out.push_str(&format!("body_{idx}:\n"));
                }
                other => {
                    let caller_key = const_hash_key_128("ZORKCALLER");
                    let cv = ctx.fresh("auth_caller");
                    let expected = ctx.lower_val(&mut out, other);
                    let ok = ctx.fresh("auth_ok");
                    out.push_str(&format!("  {cv} = call i128 @zork_kv_get(ptr %data, i64 %data_len, i128 {caller_key})\n"));
                    out.push_str(&format!("  {ok} = icmp eq i128 {cv}, {expected}\n"));
                    out.push_str(&format!("  br i1 {ok}, label %body_{idx}, label %err_auth_{idx}\n"));
                    out.push_str(&format!("err_auth_{idx}:\n  ret i64 13\n"));
                    out.push_str(&format!("body_{idx}:\n"));
                }
            }
        }

        // Lower statements into real LLVM IR
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                ctx.lower_stmt(&mut out, stmt);
            }
        }

        out.push_str("  ret i64 0\n");
        out.push_str("}\n\n");
    }

    // Solana BPF/SBF entrypoint: walk serialized accounts to reach instruction_data, then dispatch
    out.push_str("define i64 @entrypoint(ptr %input) {\n");
    out.push_str("entry:\n");
    out.push_str("  %num_accounts = load i64, ptr %input, align 1\n");
    out.push_str("  %has_accounts = icmp sgt i64 %num_accounts, 0\n");
    out.push_str("  br i1 %has_accounts, label %walk_init, label %no_accounts\n");
    out.push_str("no_accounts:\n  ret i64 2\n");
    out.push_str("walk_init:\n");
    out.push_str("  %start_off = add i64 0, 8\n");
    out.push_str("  br label %walk_cond\n");
    out.push_str("walk_cond:\n");
    out.push_str("  %i = phi i64 [ 0, %walk_init ], [ %i_next, %walk_step_end ]\n");
    out.push_str("  %off = phi i64 [ %start_off, %walk_init ], [ %off_next, %walk_step_end ]\n");
    out.push_str("  %more = icmp slt i64 %i, %num_accounts\n");
    out.push_str("  br i1 %more, label %walk_body, label %read_ix\n");
    out.push_str("walk_body:\n");
    out.push_str("  %acct_ptr = getelementptr i8, ptr %input, i64 %off\n");
    out.push_str("  %dup = load i8, ptr %acct_ptr, align 1\n");
    out.push_str("  %is_new = icmp eq i8 %dup, -1\n");
    out.push_str("  br i1 %is_new, label %walk_new, label %walk_dup\n");
    out.push_str("walk_dup:\n");
    out.push_str("  %off_dup = add i64 %off, 8\n");
    out.push_str("  br label %walk_step_end\n");
    out.push_str("walk_new:\n");
    out.push_str("  %dlen_off = add i64 %off, 80\n");
    out.push_str("  %dlen_ptr = getelementptr i8, ptr %input, i64 %dlen_off\n");
    out.push_str("  %dlen = load i64, ptr %dlen_ptr, align 1\n");
    out.push_str("  %after_hdr = add i64 %dlen_off, 8\n");
    out.push_str("  %after_data = add i64 %after_hdr, %dlen\n");
    out.push_str("  %after_pad = add i64 %after_data, 10240\n");
    out.push_str("  %aligned_tmp = add i64 %after_pad, 7\n");
    out.push_str("  %aligned = and i64 %aligned_tmp, -8\n");
    out.push_str("  %off_new = add i64 %aligned, 8\n");
    out.push_str("  br label %walk_step_end\n");
    out.push_str("walk_step_end:\n");
    out.push_str("  %off_next = phi i64 [ %off_dup, %walk_dup ], [ %off_new, %walk_new ]\n");
    out.push_str("  %i_next = add i64 %i, 1\n");
    out.push_str("  br label %walk_cond\n");
    out.push_str("read_ix:\n");
    out.push_str("  %ixlen_ptr = getelementptr i8, ptr %input, i64 %off\n");
    out.push_str("  %ixlen = load i64, ptr %ixlen_ptr, align 1\n");
    out.push_str("  %has_ix = icmp sgt i64 %ixlen, 0\n");
    out.push_str("  br i1 %has_ix, label %dispatch, label %no_ix\n");
    out.push_str("no_ix:\n  ret i64 3\n");
    out.push_str("dispatch:\n");
    out.push_str("  %ixdata_off = add i64 %off, 8\n");
    out.push_str("  %ixdata_ptr = getelementptr i8, ptr %input, i64 %ixdata_off\n");
    out.push_str("  %disc = load i8, ptr %ixdata_ptr, align 1\n");
    out.push_str("  switch i8 %disc, label %invalid [\n");
    for (idx, func) in mir.functions.iter().enumerate() {
        out.push_str(&format!("    i8 {idx}, label %dispatch_{}\n", func.name));
    }
    if mir.init.is_some() {
        let init_disc = mir.functions.len();
        out.push_str(&format!("    i8 {init_disc}, label %dispatch_init\n"));
    }
    out.push_str("  ]\n");
    for func in &mir.functions {
        let sym = format!("zork_{}_{}", mir.name.to_lowercase(), func.name);
        out.push_str(&format!(
            "dispatch_{}:\n  %rc_{} = call i64 @{sym}(ptr %input, i64 %num_accounts, ptr %ixdata_ptr, i64 %ixlen)\n  ret i64 %rc_{}\n",
            func.name, func.name, func.name
        ));
    }
    if mir.init.is_some() {
        let sym = format!("zork_{}_init", mir.name.to_lowercase());
        out.push_str(&format!(
            "dispatch_init:\n  %rc_init = call i64 @{sym}(ptr %input, i64 %num_accounts, ptr %ixdata_ptr, i64 %ixlen)\n  ret i64 %rc_init\n"
        ));
    }
    out.push_str("invalid:\n  ret i64 3\n");
    out.push_str("}\n");
    out
}

/// Emits a zero-dependency, `no_std`-compatible Rust SBF crate source
/// directly from `MirModule` for Agave 4.4.2 SBPF compilation via `cargo-build-sbf`.
///
/// Features:
/// - Full Solana SBPF entrypoint ABI deserialization (accounts, signers, writable flags, ix_data).
/// - Persistent open-addressed `(key: u128, val: u128)` KV store (32 bytes/slot) inside account 0's `data` buffer.
/// - 128-bit dual-hash keys (FNV-1a + orthogonal SplitMix) to eliminate practical 64-bit collisions.
/// - Full `u128` instruction argument decoding (16-byte LE per arg at `ix_data[1..]`) and `u128` return data.
/// - Per-record-ID keyed entity fields (`hash_combine_128(entity_field_key, record_id)`).
/// - Full `Dict` / `Map` and nested `Dict` indexing + `MapLiteral` initialization.
/// - Entity field defaults via `init` instruction (discriminant = `mir.functions.len()`).
/// - Checked `u128` arithmetic, `transfer`, `mint`, `burn`, `destroy`, `require`, `emit`, and `sol_set_return_data`.
pub fn emit_sbf_rust_crate(mir: &MirModule) -> String {
    let mut out = String::new();
    out.push_str("#![no_std]\n\n");
    out.push_str(&format!(
        "//! Generated by zorkc for Solana SBF (Agave 4.4.2)\n//! Contract: {} (version {})\n\n",
        mir.name, mir.version
    ));

    out.push_str(
        r#"const NON_DUP_MARKER: u8 = 0xff;
const MAX_ACCOUNTS: usize = 8;
const KV_SLOT_BYTES: usize = 32; // (key: u128, val: u128)
const INIT_KEY: u128 = 0x5a4f_524b_494e_4954_5a4f_524b_494e_4955; // "ZORKINITZORKINIT" | 1
const OWNER_KEY: u128 = 0x5a4f_524b_4f57_4e53_5a4f_524b_4f57_4e53; // "ZORKOWNSZORKOWNS" | 1

#[cfg(target_os = "solana")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[cfg(target_os = "solana")]
const SYSCALL_SOL_LOG: u64 = 0x2075_59bd;
#[cfg(target_os = "solana")]
const SYSCALL_SOL_SET_RETURN_DATA: u64 = 0xa226_d3eb;

#[allow(dead_code)]
#[inline(always)]
fn sol_log_bytes(msg: &[u8]) {
    #[cfg(target_os = "solana")]
    unsafe {
        let f: extern "C" fn(*const u8, u64) = core::mem::transmute(SYSCALL_SOL_LOG);
        f(msg.as_ptr(), msg.len() as u64);
    }
    #[cfg(not(target_os = "solana"))]
    let _ = msg;
}

#[allow(dead_code)]
#[inline(always)]
fn set_return_u128(val: u128) {
    #[cfg(target_os = "solana")]
    unsafe {
        let f: extern "C" fn(*const u8, u64) = core::mem::transmute(SYSCALL_SOL_SET_RETURN_DATA);
        let bytes = val.to_le_bytes();
        f(bytes.as_ptr(), 16);
    }
    #[cfg(not(target_os = "solana"))]
    let _ = val;
}

#[inline(always)]
fn hash_combine_128(seed: u128, val: u128) -> u128 {
    let mut lo = seed as u64;
    let mut hi = (seed >> 64) as u64;
    let bytes = val.to_le_bytes();
    let mut i = 0;
    while i < 16 {
        let b = bytes[i] as u64;
        lo ^= b;
        lo = lo.wrapping_mul(0x100000001b3);
        hi ^= b.wrapping_add(0x9e3779b97f4a7c15);
        hi = hi.rotate_left(13).wrapping_mul(0xbf58476d1ce4e5b9);
        i += 1;
    }
    hi ^= lo.rotate_right(17);
    hi = hi.wrapping_mul(0x94d049bb133111eb);
    (((hi as u128) << 64) | (lo as u128)) | 1
}

#[inline(always)]
unsafe fn hash_pubkey(ptr: *const u8) -> u128 {
    let mut lo: u64 = 0xcbf29ce484222325;
    let mut hi: u64 = 0x84222325cbf29ce4;
    let mut i = 0;
    while i < 32 {
        let b = *ptr.add(i) as u64;
        lo ^= b;
        lo = lo.wrapping_mul(0x100000001b3);
        hi ^= b.wrapping_add(0x9e3779b97f4a7c15);
        hi = hi.rotate_left(13).wrapping_mul(0xbf58476d1ce4e5b9);
        i += 1;
    }
    hi ^= lo.rotate_right(17);
    hi = hi.wrapping_mul(0x94d049bb133111eb);
    (((hi as u128) << 64) | (lo as u128)) | 1
}

#[inline(always)]
unsafe fn read_u64(ptr: *const u8) -> u64 {
    core::ptr::read_unaligned(ptr as *const u64)
}

#[inline(always)]
unsafe fn read_u128(ptr: *const u8) -> u128 {
    core::ptr::read_unaligned(ptr as *const u128)
}

#[inline(always)]
unsafe fn write_u128(ptr: *mut u8, val: u128) {
    core::ptr::write_unaligned(ptr as *mut u128, val);
}

#[inline(always)]
unsafe fn read_arg_u128(ix_data: *const u8, ix_len: usize, arg_idx: usize) -> u128 {
    let off = 1 + arg_idx * 16;
    if off + 16 <= ix_len {
        read_u128(ix_data.add(off))
    } else if off + 8 <= ix_len {
        read_u64(ix_data.add(off)) as u128
    } else {
        0
    }
}

#[inline(always)]
unsafe fn kv_get(data: *mut u8, data_len: usize, key: u128) -> u128 {
    let slots = data_len / KV_SLOT_BYTES;
    if slots == 0 {
        return 0;
    }
    let k = key | 1;
    let start = ((k as u64) as usize) % slots;
    let mut step = 0;
    while step < slots {
        let idx = (start + step) % slots;
        let off = idx * KV_SLOT_BYTES;
        let sk = read_u128(data.add(off));
        if sk == k {
            return read_u128(data.add(off + 16));
        }
        if sk == 0 {
            return 0;
        }
        step += 1;
    }
    0
}

#[inline(always)]
unsafe fn kv_set(data: *mut u8, data_len: usize, key: u128, val: u128) -> u64 {
    let slots = data_len / KV_SLOT_BYTES;
    if slots == 0 {
        return 4;
    }
    let k = key | 1;
    let start = ((k as u64) as usize) % slots;
    let mut step = 0;
    while step < slots {
        let idx = (start + step) % slots;
        let off = idx * KV_SLOT_BYTES;
        let sk = read_u128(data.add(off));
        if sk == k || sk == 0 {
            write_u128(data.add(off), k);
            write_u128(data.add(off + 16), val);
            return 0;
        }
        step += 1;
    }
    4
}

"#,
    );

    if let Some(init) = &mir.init {
        emit_rust_function(&mut out, "zork_init", init, true);
    }

    for (idx, func) in mir.functions.iter().enumerate() {
        let fn_sym = format!("zork_action_{idx}");
        emit_rust_function(&mut out, &fn_sym, func, false);
    }

    out.push_str(
        r#"#[no_mangle]
pub unsafe extern "C" fn entrypoint(input: *mut u8) -> u64 {
    if input.is_null() { return 1; }
    let mut off: usize = 0;
    let num_accounts = read_u64(input.add(off)) as usize;
    off += 8;
    if num_accounts == 0 { return 2; }

    let mut state_data: *mut u8 = core::ptr::null_mut();
    let mut state_len: usize = 0;
    let mut state_writable: bool = false;
    let mut caller: u128 = 0;
    let mut has_signer: bool = false;

    let mut i: usize = 0;
    while i < num_accounts {
        let dup_info = *input.add(off);
        if dup_info == NON_DUP_MARKER {
            let is_signer = *input.add(off + 1) != 0;
            let is_writable = *input.add(off + 2) != 0;
            let key_ptr = input.add(off + 8);
            // skip executable(1) + original_data_len(4) + key(32) + owner(32) + lamports(8)
            off += 8 + 32 + 32 + 8;
            let data_len = read_u64(input.add(off)) as usize;
            off += 8;
            let data_ptr = input.add(off);
            if i == 0 && i < MAX_ACCOUNTS {
                state_data = data_ptr;
                state_len = data_len;
                state_writable = is_writable;
            }
            if is_signer && !has_signer {
                has_signer = true;
                caller = hash_pubkey(key_ptr);
            }
            off += data_len;
            // MAX_PERMITTED_DATA_INCREASE = 10_240 in Solana runtime ABI
            off += 10_240;
            // Align to 8 bytes
            let rem = off % 8;
            if rem != 0 { off += 8 - rem; }
            // Skip rent_epoch (8 bytes)
            off += 8;
        } else {
            off += 8;
        }
        i += 1;
    }

    if state_data.is_null() { return 2; }
    let ix_len = read_u64(input.add(off)) as usize;
    off += 8;
    if ix_len == 0 { return 3; }
    let ix_data = input.add(off);
    let disc = *ix_data;

    // Require account 0 writable for mutating instructions
    match disc {
"#,
    );

    if mir.init.is_some() {
        let init_disc = mir.functions.len();
        out.push_str(&format!(
            "        {init_disc} => {{ if !state_writable {{ return 7; }} zork_init(state_data, state_len, ix_data, ix_len, caller, has_signer) }}\n"
        ));
    }

    for (idx, func) in mir.functions.iter().enumerate() {
        let fn_sym = format!("zork_action_{idx}");
        if func.is_action {
            out.push_str(&format!(
                "        {idx} => {{ if !state_writable {{ return 7; }} {fn_sym}(state_data, state_len, ix_data, ix_len, caller, has_signer) }}\n"
            ));
        } else {
            out.push_str(&format!(
                "        {idx} => {fn_sym}(state_data, state_len, ix_data, ix_len, caller, has_signer),\n"
            ));
        }
    }

    out.push_str("        _ => 15,\n");
    out.push_str("    }\n}\n");
    out
}

fn solana_type_name(ty: &MirType) -> String {
    match ty {
        MirType::Bool => "bool".into(),
        MirType::Uint(b) => format!("u{b}"),
        MirType::Int(b) => format!("i{b}"),
        MirType::Amount { bits, .. } => format!("u{bits}"),
        MirType::Address => "pubkey".into(),
        MirType::String => "string".into(),
        MirType::Bytes => "bytes".into(),
        MirType::List(e) => format!("vec<{}>", solana_type_name(e)),
        MirType::Array { elem, len } => format!("[{}; {len}]", solana_type_name(elem)),
        MirType::Map { key, value } => format!("map<{},{}>", solana_type_name(key), solana_type_name(value)),
        MirType::Record(r) => format!("account<{r}>"),
        MirType::Unit => "()".into(),
    }
}

pub fn emit_idl_json_from_mir(mir: &MirModule) -> String {
    let mut instrs = Vec::new();
    for (idx, func) in mir.functions.iter().enumerate() {
        let accounts: Vec<String> = func
            .params
            .iter()
            .map(|(name, ty, is_mut)| {
                format!(
                    r#"{{"name":"{}","type":"{}","isMut":{},"isSigner":{}}}"#,
                    name,
                    solana_type_name(ty),
                    is_mut,
                    !func.automated && func.auth_check.is_some()
                )
            })
            .collect();
        instrs.push(format!(
            r#"  {{"name":"{}","discriminant":{},"automated":{},"accounts":[{}]}}"#,
            func.name,
            idx,
            func.automated,
            accounts.join(",")
        ));
    }
    if let Some(init) = &mir.init {
        let accounts: Vec<String> = init
            .params
            .iter()
            .map(|(name, ty, is_mut)| {
                format!(
                    r#"{{"name":"{}","type":"{}","isMut":{},"isSigner":false}}"#,
                    name,
                    solana_type_name(ty),
                    is_mut
                )
            })
            .collect();
        instrs.push(format!(
            r#"  {{"name":"init","discriminant":{},"automated":false,"accounts":[{}]}}"#,
            mir.functions.len(),
            accounts.join(",")
        ));
    }
    format!(
        r#"{{"name":"{}","version":"{}","target":"sbf-solana-solana","instructions":[
{}
]}}
"#,
        mir.name,
        mir.version,
        instrs.join(",\n")
    )
}

pub fn emit_llvm_ir(module: &ZirModule) -> String {
    let mut out = String::new();
    out.push_str("; Generated by zorkc for Solana SBF (LLVM IR)\n");
    out.push_str(&format!("; Contract: {} (version {})\n", module.name, module.version));
    out.push_str("target triple = \"sbf-solana-solana\"\n\n");
    for action in &module.actions {
        out.push_str(&format!("; action {} (by {})\n", action.name, action.auth));
        out.push_str(&format!(
            "define i64 @zork_{}_{}(ptr %accounts, i64 %num_accounts, ptr %data, i64 %data_len) {{\n",
            module.name.to_lowercase(),
            action.name
        ));
        out.push_str("entry:\n");
        out.push_str("  ret i64 0\n");
        out.push_str("}\n\n");
    }
    out.push_str("define i64 @entrypoint(ptr %input) {\nentry:\n  ret i64 0\n}\n");
    out
}

pub fn emit_idl_json(module: &ZirModule) -> String {
    let mut instrs = Vec::new();
    for action in &module.actions {
        let accounts: Vec<String> = action
            .params
            .iter()
            .map(|p| {
                format!(
                    r#"{{"name":"{}","isMut":{},"isSigner":{}}}"#,
                    p.name,
                    p.is_mut,
                    action.auth.contains(&p.name) || action.auth == "caller"
                )
            })
            .collect();
        instrs.push(format!(
            r#"  {{"name":"{}","accounts":[{}],"auth":"{}"}}"#,
            action.name,
            accounts.join(","),
            action.auth
        ));
    }
    format!(
        r#"{{"name":"{}","version":"{}","instructions":[
{}
]}}
"#,
        module.name,
        module.version,
        instrs.join(",\n")
    )
}

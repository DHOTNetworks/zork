//! Direct EVM Yul and ABI JSON code generator.

pub mod abi;
pub mod asm;

use std::collections::{BTreeSet, HashMap, HashSet};

use zork_ir::mir::{MirBinOp, MirModule, MirStmt, MirTerminator, MirType, MirValue};
use zork_ir::ZirModule;

use crate::abi::{
    abi_encode_dynamic_words, abi_type_name, event_signature, event_topic, function_selector,
    is_dynamic_abi_type, is_singleton_param, parse_int_256_be, ModuleTypeInfo, StorageLayout,
    OWNER_SLOT, REENTRANCY_GUARD_SLOT,
};

struct YulEnv<'a> {
    func_name: &'a str,
    rec_params: &'a HashMap<String, String>,
    singleton_records: &'a BTreeSet<String>,
    singleton_params: &'a HashSet<String>,
    param_names: &'a HashSet<String>,
    type_info: &'a ModuleTypeInfo,
    scratch_off: u64,
}

fn emit_yul_arith_helpers(out: &mut String, indent: &str) {
    out.push_str(&format!("{indent}function safeAdd(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  r := add(a, b)\n"));
    out.push_str(&format!("{indent}  if lt(r, a) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSub(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if gt(b, a) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := sub(a, b)\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeMul(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(a) {{ r := 0 leave }}\n"));
    out.push_str(&format!("{indent}  r := mul(a, b)\n"));
    out.push_str(&format!("{indent}  if iszero(eq(div(r, a), b)) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeDiv(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(b) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := div(a, b)\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeMod(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(b) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := mod(a, b)\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSAdd(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  r := add(a, b)\n"));
    out.push_str(&format!("{indent}  if slt(b, 0) {{ if sgt(r, a) {{ revert(0, 0) }} leave }}\n"));
    out.push_str(&format!("{indent}  if slt(r, a) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSSub(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  r := sub(a, b)\n"));
    out.push_str(&format!("{indent}  if slt(b, 0) {{ if slt(r, a) {{ revert(0, 0) }} leave }}\n"));
    out.push_str(&format!("{indent}  if sgt(r, a) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSMul(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(a) {{ r := 0 leave }}\n"));
    out.push_str(&format!("{indent}  if and(eq(a, not(0)), eq(b, shl(255, 1))) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := mul(a, b)\n"));
    out.push_str(&format!("{indent}  if iszero(eq(sdiv(r, a), b)) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSDiv(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(b) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  if and(eq(a, shl(255, 1)), eq(b, not(0))) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := sdiv(a, b)\n"));
    out.push_str(&format!("{indent}}}\n"));
    out.push_str(&format!("{indent}function safeSMod(a, b) -> r {{\n"));
    out.push_str(&format!("{indent}  if iszero(b) {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}  r := smod(a, b)\n"));
    out.push_str(&format!("{indent}}}\n"));
}

fn emit_yul_param_checks(
    out: &mut String,
    indent: &str,
    pname: &str,
    pty: &MirType,
    in_init: bool,
) {
    match pty {
        MirType::Address => {
            out.push_str(&format!("{indent}if shr(160, arg_{pname}) {{ revert(0, 0) }}\n"));
            if in_init {
                out.push_str(&format!("{indent}if iszero(arg_{pname}) {{ revert(0, 0) }}\n"));
            }
        }
        MirType::Bool => {
            out.push_str(&format!("{indent}if gt(arg_{pname}, 1) {{ revert(0, 0) }}\n"));
        }
        MirType::Uint(bits) | MirType::Amount { bits, .. } if *bits < 256 => {
            out.push_str(&format!("{indent}if shr({bits}, arg_{pname}) {{ revert(0, 0) }}\n"));
        }
        MirType::Int(bits) if *bits < 256 && *bits >= 8 && *bits % 8 == 0 => {
            let byte_idx = (*bits / 8) - 1;
            out.push_str(&format!(
                "{indent}if iszero(eq(signextend({byte_idx}, arg_{pname}), arg_{pname})) {{ revert(0, 0) }}\n"
            ));
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_yul_stmt(
    out: &mut String,
    indent: &str,
    mir: &MirModule,
    func_name: &str,
    stmt: &MirStmt,
    env: &YulEnv<'_>,
    layout: &mut StorageLayout,
    in_init: bool,
    emit_mem_base: u64,
    declared_locals: &mut HashSet<String>,
) {
    match stmt {
        MirStmt::Require { cond, .. } => {
            out.push_str(&format!(
                "{indent}if iszero({}) {{ revert(0, 0) }}\n",
                emit_val(cond, env, layout, in_init)
            ));
        }
        MirStmt::Assign {
            target: MirValue::Local(name),
            value,
        } => {
            let val_str = emit_val(value, env, layout, in_init);
            if declared_locals.insert(name.clone()) {
                out.push_str(&format!("{indent}let arg_{name} := {val_str}\n"));
            } else {
                out.push_str(&format!("{indent}arg_{name} := {val_str}\n"));
            }
        }
        MirStmt::Assign { target, value } => {
            let val_str = emit_val(value, env, layout, in_init);
            let slot_expr = emit_target_slot_yul(target, env, layout, in_init);
            out.push_str(&format!("{indent}sstore({slot_expr}, {val_str})\n"));
        }
        MirStmt::CheckedBinOp {
            dst,
            op,
            lhs,
            rhs,
            ty,
        } => {
            let is_cmp = matches!(
                op,
                MirBinOp::Eq
                    | MirBinOp::NotEq
                    | MirBinOp::Lt
                    | MirBinOp::LtEq
                    | MirBinOp::Gt
                    | MirBinOp::GtEq
                    | MirBinOp::And
                    | MirBinOp::Or
            );
            let signed = if is_cmp {
                env.type_info.is_signed_val(func_name, lhs, env.rec_params)
                    || env.type_info.is_signed_val(func_name, rhs, env.rec_params)
            } else {
                matches!(ty, MirType::Int(_))
            };
            let expr = emit_binop_yul(*op, lhs, rhs, signed, env, layout, in_init);
            if declared_locals.insert(dst.clone()) {
                out.push_str(&format!("{indent}let arg_{dst} := {expr}\n"));
            } else {
                out.push_str(&format!("{indent}arg_{dst} := {expr}\n"));
            }
            match ty {
                MirType::Uint(bits) | MirType::Amount { bits, .. }
                    if matches!(op, MirBinOp::Add | MirBinOp::Mul) && *bits < 256 =>
                {
                    out.push_str(&format!("{indent}if shr({bits}, arg_{dst}) {{ revert(0, 0) }}\n"));
                }
                MirType::Int(bits)
                    if matches!(
                        op,
                        MirBinOp::Add | MirBinOp::Sub | MirBinOp::Mul | MirBinOp::Div
                    ) && *bits < 256
                        && *bits >= 8
                        && *bits % 8 == 0 =>
                {
                    let byte_idx = (*bits / 8) - 1;
                    out.push_str(&format!(
                        "{indent}if iszero(eq(signextend({byte_idx}, arg_{dst}), arg_{dst})) {{ revert(0, 0) }}\n"
                    ));
                }
                _ => {}
            }
        }
        MirStmt::Transfer { amount, from, to } => {
            let amt = emit_val(amount, env, layout, in_init);
            let from_slot = emit_res_slot_yul(from, env, layout, in_init);
            let to_slot = emit_res_slot_yul(to, env, layout, in_init);
            let range_chk = match env.type_info.transfer_check_bits(func_name, amount, to, env.rec_params) {
                Some(bits) => format!("{indent}  if shr({bits}, _to_next) {{ revert(0, 0) }}\n"),
                None => String::new(),
            };
            out.push_str(&format!(
                "{indent}{{\n{indent}  let _from_slot := {from_slot}\n{indent}  let _to_slot := {to_slot}\n{indent}  let _from_bal := sload(_from_slot)\n{indent}  if gt({amt}, _from_bal) {{ revert(0, 0) }}\n{indent}  sstore(_from_slot, sub(_from_bal, {amt}))\n{indent}  let _to_next := safeAdd(sload(_to_slot), {amt})\n{range_chk}{indent}  sstore(_to_slot, _to_next)\n{indent}}}\n"
            ));
        }
        MirStmt::Mint { amount, to } => {
            let amt = emit_val(amount, env, layout, in_init);
            let to_slot = emit_res_slot_yul(to, env, layout, in_init);
            let range_chk = match env.type_info.transfer_check_bits(func_name, amount, to, env.rec_params) {
                Some(bits) => format!("{indent}  if shr({bits}, _to_next) {{ revert(0, 0) }}\n"),
                None => String::new(),
            };
            out.push_str(&format!(
                "{indent}{{\n{indent}  let _to_slot := {to_slot}\n{indent}  let _to_next := safeAdd(sload(_to_slot), {amt})\n{range_chk}{indent}  sstore(_to_slot, _to_next)\n{indent}}}\n"
            ));
        }
        MirStmt::Burn { amount, from } => {
            let amt = emit_val(amount, env, layout, in_init);
            let from_slot = emit_res_slot_yul(from, env, layout, in_init);
            out.push_str(&format!(
                "{indent}{{\n{indent}  let _from_slot := {from_slot}\n{indent}  sstore(_from_slot, safeSub(sload(_from_slot), {amt}))\n{indent}}}\n"
            ));
        }
        MirStmt::Emit { event_name, args } => {
            let sig = event_signature(event_name, mir);
            let topic = event_topic(&sig);
            let mut topic_hex = String::with_capacity(66);
            topic_hex.push_str("0x");
            for b in topic {
                topic_hex.push_str(&format!("{b:02x}"));
            }
            let ev_decl = mir.events.iter().find(|e| e.name == *event_name);
            let mut indexed_args = Vec::new();
            let mut data_args: Vec<(&MirValue, bool)> = Vec::new();
            for (i, arg) in args.iter().enumerate() {
                if ev_decl.is_some_and(|e| e.is_indexed(i)) && indexed_args.len() < 3 {
                    indexed_args.push(arg);
                } else {
                    let is_dyn = ev_decl
                        .and_then(|e| e.params.get(i))
                        .is_some_and(|(_, t)| is_dynamic_abi_type(t));
                    data_args.push((arg, is_dyn));
                }
            }
            if indexed_args.is_empty() && data_args.is_empty() {
                out.push_str(&format!("{indent}log1(0, 0, {topic_hex}) // event {sig}\n"));
            } else {
                out.push_str(&format!("{indent}{{\n"));
                let mut topics = vec![topic_hex];
                for (i, arg) in indexed_args.iter().enumerate() {
                    let v = emit_val(arg, env, layout, in_init);
                    out.push_str(&format!("{indent}  let _ev_t{i} := {v}\n"));
                    topics.push(format!("_ev_t{i}"));
                }
                let (data_off, data_len) = if data_args.is_empty() {
                    ("0".to_string(), "0".to_string())
                } else {
                    let mut tail_off = data_args.len() * 32;
                    for (i, (arg, is_dyn)) in data_args.iter().enumerate() {
                        let head_off = (emit_mem_base as usize) + i * 32;
                        if *is_dyn {
                            out.push_str(&format!("{indent}  mstore(0x{head_off:x}, {tail_off})\n"));
                            let tail_abs = (emit_mem_base as usize) + tail_off;
                            match arg {
                                MirValue::Str(s) => {
                                    let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                    out.push_str(&format!("{indent}  mstore(0x{tail_abs:x}, {len})\n"));
                                    for (wi, word) in words.iter().enumerate() {
                                        let woff = tail_abs + 32 + wi * 32;
                                        let mut hex = String::with_capacity(66);
                                        hex.push_str("0x");
                                        for b in word {
                                            hex.push_str(&format!("{b:02x}"));
                                        }
                                        out.push_str(&format!("{indent}  mstore(0x{woff:x}, {hex})\n"));
                                    }
                                    tail_off += 32 + words.len() * 32;
                                }
                                _ => {
                                    let v = emit_val(arg, env, layout, in_init);
                                    out.push_str(&format!("{indent}  let _ev_d{i} := {v}\n"));
                                    out.push_str(&format!("{indent}  mstore(0x{tail_abs:x}, 32)\n"));
                                    let woff = tail_abs + 32;
                                    out.push_str(&format!("{indent}  mstore(0x{woff:x}, _ev_d{i})\n"));
                                    tail_off += 64;
                                }
                            }
                        } else {
                            let v = emit_val(arg, env, layout, in_init);
                            out.push_str(&format!("{indent}  let _ev_d{i} := {v}\n"));
                            out.push_str(&format!("{indent}  mstore(0x{head_off:x}, _ev_d{i})\n"));
                        }
                    }
                    (format!("0x{emit_mem_base:x}"), tail_off.to_string())
                };
                let log_op = match topics.len() {
                    1 => "log1",
                    2 => "log2",
                    3 => "log3",
                    _ => "log4",
                };
                out.push_str(&format!(
                    "{indent}  {log_op}({data_off}, {data_len}, {}) // event {sig}\n{indent}}}\n",
                    topics.join(", ")
                ));
            }
        }
        MirStmt::ExternalCall { target, .. } => {
            out.push_str(&format!("{indent}// external call: {target}\n"));
        }
        MirStmt::Create { type_name } => {
            let count_slot = layout.slot_of_field("__count", type_name);
            out.push_str(&format!(
                "{indent}{{\n{indent}  let _c_slot := {count_slot}\n{indent}  sstore(_c_slot, safeAdd(sload(_c_slot), 1))\n{indent}}}\n"
            ));
        }
        MirStmt::Destroy { target } => {
            let (rec_name, is_singleton) = match target {
                MirValue::Local(n) => (
                    env.rec_params
                        .get(n)
                        .cloned()
                        .unwrap_or_else(|| "record".to_string()),
                    env.singleton_params.contains(n),
                ),
                _ => ("record".to_string(), false),
            };
            let base_slot = layout.slot_of_field("__destroyed", &rec_name);
            let slot_expr = if is_singleton {
                base_slot.to_string()
            } else {
                let target_val = emit_val(target, env, layout, in_init);
                let map_fn = map_slot_fn_name(in_init);
                format!("{map_fn}({target_val}, {base_slot})")
            };
            out.push_str(&format!(
                "{indent}{{\n{indent}  let _d_slot := {slot_expr}\n{indent}  if sload(_d_slot) {{ revert(0, 0) }}\n{indent}  sstore(_d_slot, 1)\n{indent}}}\n"
            ));
        }
    }
}

fn emit_yul_dynamic_return(
    out: &mut String,
    indent: &str,
    val_opt: Option<&MirValue>,
    env: &YulEnv<'_>,
    layout: &mut StorageLayout,
    in_init: bool,
) {
    match val_opt {
        Some(MirValue::Str(s)) => {
            out.push_str(&format!("{indent}mstore(0, 0x20)\n"));
            let (len, words) = abi_encode_dynamic_words(s.as_bytes());
            out.push_str(&format!("{indent}mstore(32, {len})\n"));
            for (wi, word) in words.iter().enumerate() {
                let woff = 64 + wi * 32;
                let mut hex = String::with_capacity(66);
                hex.push_str("0x");
                for b in word {
                    hex.push_str(&format!("{b:02x}"));
                }
                out.push_str(&format!("{indent}mstore({woff}, {hex})\n"));
            }
            let total_len = 64 + words.len() * 32;
            out.push_str(&format!("{indent}return(0, {total_len})\n"));
        }
        _ => {
            let ret_expr = val_opt
                .map(|v| emit_val(v, env, layout, in_init))
                .unwrap_or_else(|| "0".into());
            // Write value at 64 before the header at 0/32 because evaluating
            // `ret_expr` (e.g. mapSlot) may clobber scratch memory 0..64.
            out.push_str(&format!(
                "{indent}mstore(64, {ret_expr})\n{indent}mstore(0, 0x20)\n{indent}mstore(32, 32)\n{indent}return(0, 96)\n"
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_yul_fn_body(
    out: &mut String,
    indent: &str,
    mir: &MirModule,
    func: &zork_ir::mir::MirFunction,
    env: &YulEnv<'_>,
    layout: &mut StorageLayout,
    in_init: bool,
    emit_mem_base: u64,
    declared_locals: &mut HashSet<String>,
) {
    let is_cfg = func.blocks.len() > 1
        || func.blocks.iter().any(|bb| {
            matches!(
                bb.terminator,
                MirTerminator::Jump(_) | MirTerminator::Branch { .. } | MirTerminator::Revert(_)
            )
        });

    if !is_cfg {
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                emit_yul_stmt(
                    out,
                    indent,
                    mir,
                    &func.name,
                    stmt,
                    env,
                    layout,
                    in_init,
                    emit_mem_base,
                    declared_locals,
                );
            }
        }
        if !in_init {
            if func.is_action {
                out.push_str(&format!("{indent}exitGuard()\n"));
            }
            if func.ret_ty != MirType::Unit {
                let ret_val = func.blocks.last().and_then(|bb| match &bb.terminator {
                    MirTerminator::Return(Some(v)) => Some(v),
                    _ => None,
                });
                if is_dynamic_abi_type(&func.ret_ty) {
                    emit_yul_dynamic_return(out, indent, ret_val, env, layout, in_init);
                } else {
                    let ret_expr = ret_val
                        .map(|v| emit_val(v, env, layout, in_init))
                        .unwrap_or_else(|| "1".into());
                    out.push_str(&format!("{indent}mstore(0, {ret_expr})\n{indent}return(0, 32)\n"));
                }
            }
        }
        return;
    }

    // Collect all local variables declared anywhere in CFG so they stay in scope across switch cases
    for bb in &func.blocks {
        for stmt in &bb.stmts {
            let name_opt = match stmt {
                MirStmt::Assign {
                    target: MirValue::Local(n),
                    ..
                } => Some(n),
                MirStmt::CheckedBinOp { dst, .. } => Some(dst),
                _ => None,
            };
            if let Some(name) = name_opt {
                if declared_locals.insert(name.clone()) {
                    out.push_str(&format!("{indent}let arg_{name} := 0\n"));
                }
            }
        }
    }
    let has_dyn_ret = !in_init && is_dynamic_abi_type(&func.ret_ty);
    let has_ret_val = !in_init && func.ret_ty != MirType::Unit && !has_dyn_ret;
    if has_ret_val {
        out.push_str(&format!("{indent}let _ret := 0\n"));
    }

    let entry_id = func.blocks.first().map(|b| b.id).unwrap_or(0);
    out.push_str(&format!("{indent}for {{ let _bb := {entry_id} }} 1 {{}} {{\n"));
    out.push_str(&format!("{indent}  switch _bb\n"));
    let case_indent = format!("{indent}    ");
    for bb in &func.blocks {
        out.push_str(&format!("{indent}  case {} {{\n", bb.id));
        for stmt in &bb.stmts {
            emit_yul_stmt(
                out,
                &case_indent,
                mir,
                &func.name,
                stmt,
                env,
                layout,
                in_init,
                emit_mem_base,
                declared_locals,
            );
        }
        match &bb.terminator {
            MirTerminator::Jump(target) => {
                out.push_str(&format!("{case_indent}_bb := {target}\n"));
            }
            MirTerminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                let cond_str = emit_val(cond, env, layout, in_init);
                out.push_str(&format!(
                    "{case_indent}switch {cond_str}\n{case_indent}case 0 {{ _bb := {else_bb} }}\n{case_indent}default {{ _bb := {then_bb} }}\n"
                ));
            }
            MirTerminator::Revert(_) => {
                out.push_str(&format!("{case_indent}revert(0, 0)\n"));
            }
            MirTerminator::Return(val_opt) => {
                if has_dyn_ret {
                    if func.is_action {
                        out.push_str(&format!("{case_indent}exitGuard()\n"));
                    }
                    emit_yul_dynamic_return(
                        out,
                        &case_indent,
                        val_opt.as_ref(),
                        env,
                        layout,
                        in_init,
                    );
                } else {
                    if has_ret_val {
                        let ret_expr = val_opt
                            .as_ref()
                            .map(|v| emit_val(v, env, layout, in_init))
                            .unwrap_or_else(|| "1".into());
                        out.push_str(&format!("{case_indent}_ret := {ret_expr}\n"));
                    }
                    out.push_str(&format!("{case_indent}break\n"));
                }
            }
        }
        out.push_str(&format!("{indent}  }}\n"));
    }
    out.push_str(&format!("{indent}  default {{ revert(0, 0) }}\n"));
    out.push_str(&format!("{indent}}}\n"));

    if !in_init {
        if func.is_action {
            out.push_str(&format!("{indent}exitGuard()\n"));
        }
        if has_ret_val {
            out.push_str(&format!("{indent}mstore(0, _ret)\n{indent}return(0, 32)\n"));
        }
    }
}

/// Lowers a typed `MirModule` into strict, auditable EVM Yul (Shanghai `sload`/`sstore` guard).
pub fn emit_yul_from_mir(mir: &MirModule) -> String {
    emit_yul_from_mir_with_options(mir, false)
}

/// Lowers a typed `MirModule` into strict, auditable EVM Yul with optional
/// Cancun/Osaka EIP-1153 transient storage (`tload`/`tstore`) reentrancy guard.
pub fn emit_yul_from_mir_with_options(mir: &MirModule, use_transient_guard: bool) -> String {
    let mut layout = StorageLayout::from_mir(mir);
    let type_info = ModuleTypeInfo::from_mir(mir);
    let mut out = String::new();
    out.push_str("// Generated by zorkc for EVM (Yul from MIR)\n");
    out.push_str(&format!("object \"{}\" {{\n", mir.name));
    out.push_str("  code {\n");
    out.push_str("    if callvalue() { revert(0, 0) }\n");
    out.push_str(&format!("    sstore({OWNER_SLOT}, caller())\n"));
    if let Some(init) = &mir.init {
        let abi_init_params: Vec<_> = init
            .params
            .iter()
            .filter(|(_, t, _)| !is_singleton_param(mir, t))
            .collect();
        let init_singleton_params: HashSet<String> = init
            .params
            .iter()
            .filter(|(_, t, _)| is_singleton_param(mir, t))
            .map(|(n, _, _)| n.clone())
            .collect();
        let scratch = ((abi_init_params.len() * 32) as u64).max(64);
        emit_yul_arith_helpers(&mut out, "    ");
        out.push_str(&format!(
            "    function initMapSlot(key, baseSlot) -> slot {{\n      mstore({scratch}, key)\n      mstore({}, baseSlot)\n      slot := keccak256({scratch}, 64)\n    }}\n",
            scratch + 32
        ));
        if !abi_init_params.is_empty() {
            let args_bytes = abi_init_params.len() * 32;
            out.push_str(&format!(
                "    // Decode {} ABI-encoded constructor args appended after bytecode\n",
                abi_init_params.len()
            ));
            out.push_str(&format!(
                "    codecopy(0, sub(codesize(), {args_bytes}), {args_bytes})\n"
            ));
            for (i, (pname, pty, _)) in abi_init_params.iter().enumerate() {
                out.push_str(&format!("    let arg_{pname} := mload({})\n", i * 32));
                emit_yul_param_checks(&mut out, "    ", pname, pty, true);
            }
        }
        let rec_params = StorageLayout::record_params_of(init);
        let init_param_names: HashSet<String> =
            abi_init_params.iter().map(|(n, _, _)| n.clone()).collect();
        let mut init_declared = init_param_names.clone();
        let env = YulEnv {
            func_name: &init.name,
            rec_params: &rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &init_singleton_params,
            param_names: &init_param_names,
            type_info: &type_info,
            scratch_off: scratch,
        };
        emit_yul_fn_body(
            &mut out,
            "    ",
            mir,
            init,
            &env,
            &mut layout,
            true,
            scratch + 64,
            &mut init_declared,
        );
    }
    out.push_str("    datacopy(0, dataoffset(\"runtime\"), datasize(\"runtime\"))\n");
    out.push_str("    return(0, datasize(\"runtime\"))\n");
    out.push_str("  }\n");
    out.push_str("  object \"runtime\" {\n");
    out.push_str("    code {\n");
    // Checked arithmetic runtime helpers (unsigned + signed)
    emit_yul_arith_helpers(&mut out, "      ");
    // Reentrancy guard + keccak256 mapping slot helper
    if use_transient_guard {
        out.push_str(&format!(
            "      function enterGuard() {{\n        if tload({REENTRANCY_GUARD_SLOT}) {{ revert(0, 0) }}\n        tstore({REENTRANCY_GUARD_SLOT}, 1)\n      }}\n"
        ));
        out.push_str(&format!(
            "      function exitGuard() {{ tstore({REENTRANCY_GUARD_SLOT}, 0) }}\n"
        ));
    } else {
        out.push_str(&format!(
            "      function enterGuard() {{\n        if sload({REENTRANCY_GUARD_SLOT}) {{ revert(0, 0) }}\n        sstore({REENTRANCY_GUARD_SLOT}, 1)\n      }}\n"
        ));
        out.push_str(&format!(
            "      function exitGuard() {{ sstore({REENTRANCY_GUARD_SLOT}, 0) }}\n"
        ));
    }
    out.push_str(
        "      function mapSlot(key, baseSlot) -> slot {\n        mstore(0, key)\n        mstore(32, baseSlot)\n        slot := keccak256(0, 64)\n      }\n",
    );
    out.push_str("      if callvalue() { revert(0, 0) }\n");
    out.push_str("      if lt(calldatasize(), 4) { revert(0, 0) }\n");
    out.push_str("      let selector := shr(224, calldataload(0))\n");
    out.push_str("      switch selector\n");

    for func in &mir.functions {
        let abi_params: Vec<_> = func
            .params
            .iter()
            .filter(|(_, t, _)| !is_singleton_param(mir, t))
            .collect();
        let fn_singleton_params: HashSet<String> = func
            .params
            .iter()
            .filter(|(_, t, _)| is_singleton_param(mir, t))
            .map(|(n, _, _)| n.clone())
            .collect();
        let param_tys: Vec<String> = abi_params.iter().map(|(_, t, _)| abi_type_name(t)).collect();
        let sig = format!("{}({})", func.name, param_tys.join(","));
        let sel = function_selector(&sig);
        out.push_str(&format!("      case 0x{sel:08x} {{ // {sig}\n"));
        if func.is_action {
            out.push_str("        enterGuard()\n");
        }

        // Calldata decoding with bounds & ABI bit-width range checks
        let min_size = 4 + abi_params.len() * 32;
        if !abi_params.is_empty() {
            out.push_str(&format!("        if lt(calldatasize(), {min_size}) {{ revert(0, 0) }}\n"));
        }
        for (i, (pname, pty, _)) in abi_params.iter().enumerate() {
            out.push_str(&format!("        let arg_{pname} := calldataload({})\n", 4 + i * 32));
            emit_yul_param_checks(&mut out, "        ", pname, pty, false);
        }

        let rec_params = StorageLayout::record_params_of(func);
        let param_names: HashSet<String> = abi_params.iter().map(|(n, _, _)| n.clone()).collect();
        let env = YulEnv {
            func_name: &func.name,
            rec_params: &rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &fn_singleton_params,
            param_names: &param_names,
            type_info: &type_info,
            scratch_off: 0,
        };

        // Auth check
        if let Some(auth) = &func.auth_check {
            match auth {
                MirValue::Bool(true) => out.push_str("        // auth: anyone\n"),
                MirValue::Caller => out.push_str("        // auth: caller\n"),
                other => out.push_str(&format!(
                    "        if iszero(caller()) {{ revert(0, 0) }}\n        if iszero(eq(caller(), {})) {{ revert(0, 0) }}\n",
                    emit_val(other, &env, &mut layout, false)
                )),
            }
        }

        // Automated action timestamp / interval guard (keyed per record ID when interval is a record field)
        if func.automated {
            let last_paid_base = layout.slot_of_field(&func.name, "last_run");
            let last_paid_slot = match &func.automated_interval {
                Some(MirValue::Field { base, .. })
                    if rec_params.contains_key(base) && !fn_singleton_params.contains(base) =>
                {
                    format!("mapSlot(arg_{base}, {last_paid_base})")
                }
                _ => last_paid_base.to_string(),
            };
            let next_ts = match &func.automated_interval {
                Some(iv) => format!("safeAdd(timestamp(), {})", emit_val(iv, &env, &mut layout, false)),
                None => "timestamp()".to_string(),
            };
            out.push_str(&format!(
                "        // automated keeper interval guard\n        let _last_run_slot := {last_paid_slot}\n        if lt(timestamp(), sload(_last_run_slot)) {{ revert(0, 0) }}\n        sstore(_last_run_slot, {next_ts})\n"
            ));
        }

        let mut declared_locals = param_names.clone();
        emit_yul_fn_body(
            &mut out,
            "        ",
            mir,
            func,
            &env,
            &mut layout,
            false,
            0x80,
            &mut declared_locals,
        );
        out.push_str("      }\n");
    }

    // Emit Chainlink-compatible checkUpkeep() / performUpkeep() when any action is automated
    if mir.functions.iter().any(|f| f.automated) {
        let check_sel = function_selector("checkUpkeep(bytes)");
        let perform_sel = function_selector("performUpkeep(bytes)");
        out.push_str(&format!(
            "      case 0x{check_sel:08x} {{ // checkUpkeep(bytes)\n        mstore(0, 1)\n        return(0, 32)\n      }}\n"
        ));
        out.push_str(&format!(
            "      case 0x{perform_sel:08x} {{ // performUpkeep(bytes)\n        enterGuard()\n        exitGuard()\n      }}\n"
        ));
    }

    out.push_str("      default { revert(0, 0) }\n");
    out.push_str("    }\n");
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

fn map_slot_fn_name(in_init: bool) -> &'static str {
    if in_init { "initMapSlot" } else { "mapSlot" }
}

fn emit_target_slot_yul(val: &MirValue, env: &YulEnv<'_>, layout: &mut StorageLayout, in_init: bool) -> String {
    let _ = env.scratch_off;
    match val {
        MirValue::Index { base, index } => {
            let base_slot = emit_target_slot_yul(base, env, layout, in_init);
            let idx_str = emit_val(index, env, layout, in_init);
            format!("{}({idx_str}, {base_slot})", map_slot_fn_name(in_init))
        }
        MirValue::Field { base, field } => {
            if let Some(rec_name) = env.rec_params.get(base) {
                let base_slot = layout.slot_of_field(rec_name, field);
                if env.singleton_params.contains(base) {
                    base_slot.to_string()
                } else {
                    format!("{}(arg_{base}, {base_slot})", map_slot_fn_name(in_init))
                }
            } else if in_init && layout.record_names.contains(base) {
                let base_slot = layout.slot_of_field(base, field);
                if env.singleton_records.contains(base) {
                    base_slot.to_string()
                } else {
                    format!("{}(0, {base_slot})", map_slot_fn_name(in_init))
                }
            } else {
                layout.slot_of_field(base, field).to_string()
            }
        }
        MirValue::Local(n) => layout.slot_of(n).to_string(),
        _ => "1".into(),
    }
}

fn emit_res_slot_yul(val: &MirValue, env: &YulEnv<'_>, layout: &mut StorageLayout, in_init: bool) -> String {
    match val {
        MirValue::Local(n) => {
            if let Some(rec_name) = env.rec_params.get(n) {
                let base_slot = layout.slot_of_field(rec_name, "amount");
                if env.singleton_params.contains(n) {
                    base_slot.to_string()
                } else {
                    format!("{}(arg_{n}, {base_slot})", map_slot_fn_name(in_init))
                }
            } else {
                layout.slot_of_field(n, "amount").to_string()
            }
        }
        MirValue::Field { .. } | MirValue::Index { .. } => emit_target_slot_yul(val, env, layout, in_init),
        _ => "1".into(),
    }
}

fn emit_binop_yul(
    op: MirBinOp,
    lhs: &MirValue,
    rhs: &MirValue,
    signed: bool,
    env: &YulEnv<'_>,
    layout: &mut StorageLayout,
    in_init: bool,
) -> String {
    let a = emit_val(lhs, env, layout, in_init);
    let b = emit_val(rhs, env, layout, in_init);
    match op {
        MirBinOp::Add => format!("{}({a}, {b})", if signed { "safeSAdd" } else { "safeAdd" }),
        MirBinOp::Sub => format!("{}({a}, {b})", if signed { "safeSSub" } else { "safeSub" }),
        MirBinOp::Mul => format!("{}({a}, {b})", if signed { "safeSMul" } else { "safeMul" }),
        MirBinOp::Div => format!("{}({a}, {b})", if signed { "safeSDiv" } else { "safeDiv" }),
        MirBinOp::Rem => format!("{}({a}, {b})", if signed { "safeSMod" } else { "safeMod" }),
        MirBinOp::Eq => format!("eq({a}, {b})"),
        MirBinOp::NotEq => format!("iszero(eq({a}, {b}))"),
        MirBinOp::Lt => format!("{}({a}, {b})", if signed { "slt" } else { "lt" }),
        MirBinOp::LtEq => format!("iszero({}({a}, {b}))", if signed { "sgt" } else { "gt" }),
        MirBinOp::Gt => format!("{}({a}, {b})", if signed { "sgt" } else { "gt" }),
        MirBinOp::GtEq => format!("iszero({}({a}, {b}))", if signed { "slt" } else { "lt" }),
        MirBinOp::And => format!("and(iszero(iszero({a})), iszero(iszero({b})))"),
        MirBinOp::Or => format!("or(iszero(iszero({a})), iszero(iszero({b})))"),
    }
}

fn emit_val(val: &MirValue, env: &YulEnv<'_>, layout: &mut StorageLayout, in_init: bool) -> String {
    match val {
        MirValue::Local(n) if n == "expr" => "1".into(),
        MirValue::Local(n) if n == "timestamp" && !env.param_names.contains(n) => "timestamp()".into(),
        MirValue::Local(n) if env.singleton_params.contains(n) => "0".into(),
        MirValue::Local(n) => format!("arg_{n}"),
        MirValue::Field { .. } | MirValue::Index { .. } => {
            format!("sload({})", emit_target_slot_yul(val, env, layout, in_init))
        }
        MirValue::MapLiteral(_) => "0".into(),
        MirValue::Not(inner) => format!("iszero({})", emit_val(inner, env, layout, in_init)),
        MirValue::Binary { op, lhs, rhs } => {
            let signed = env.type_info.is_signed_val(env.func_name, lhs, env.rec_params)
                || env.type_info.is_signed_val(env.func_name, rhs, env.rec_params);
            emit_binop_yul(*op, lhs, rhs, signed, env, layout, in_init)
        }
        MirValue::Bool(true) => "1".into(),
        MirValue::Bool(false) => "0".into(),
        MirValue::Int(v) => {
            if v.trim_start().starts_with('-') {
                let bytes = parse_int_256_be(v);
                if bytes.iter().all(|&b| b == 0) {
                    "0".into()
                } else {
                    let mut hex = String::with_capacity(66);
                    hex.push_str("0x");
                    for b in bytes {
                        hex.push_str(&format!("{b:02x}"));
                    }
                    hex
                }
            } else {
                v.clone()
            }
        }
        MirValue::Str(s) => {
            let hash = crate::abi::keccak256(s.as_bytes());
            let mut hex = String::with_capacity(66);
            hex.push_str("0x");
            for b in hash {
                hex.push_str(&format!("{b:02x}"));
            }
            hex
        }
        MirValue::Caller => "caller()".into(),
        MirValue::Owner => format!("sload({OWNER_SLOT})"),
    }
}

pub fn emit_yul(module: &ZirModule) -> String {
    let mut out = String::new();
    out.push_str("// Generated by zorkc for EVM (Yul)\n");
    out.push_str(&format!("object \"{}\" {{\n", module.name));
    out.push_str("  code {\n");
    out.push_str("    datacopy(0, dataoffset(\"runtime\"), datasize(\"runtime\"))\n");
    out.push_str("    return(0, datasize(\"runtime\"))\n");
    out.push_str("  }\n");
    out.push_str("  object \"runtime\" {\n");
    out.push_str("    code {\n");
    out.push_str("      function safeAdd(a, b) -> r {\n");
    out.push_str("        r := add(a, b)\n");
    out.push_str("        if lt(r, a) { revert(0, 0) }\n");
    out.push_str("      }\n");
    out.push_str("      function safeSub(a, b) -> r {\n");
    out.push_str("        if gt(b, a) { revert(0, 0) }\n");
    out.push_str("        r := sub(a, b)\n");
    out.push_str("      }\n");
    out.push_str("      function enterGuard() {\n");
    out.push_str("        if sload(0) { revert(0, 0) }\n");
    out.push_str("        sstore(0, 1)\n");
    out.push_str("      }\n");
    out.push_str("      function exitGuard() { sstore(0, 0) }\n");
    out.push_str("      let selector := shr(224, calldataload(0))\n");
    out.push_str("      switch selector\n");
    for (idx, action) in module.actions.iter().enumerate() {
        out.push_str(&format!(
            "      case 0x{:08x} {{ // action {} (by {})\n",
            0xa0000000u32 + idx as u32,
            action.name,
            action.auth
        ));
        out.push_str("        enterGuard()\n");
        for req in &action.requires {
            out.push_str(&format!("        // requires: {req}\n"));
        }
        out.push_str("        exitGuard()\n");
        out.push_str("      }\n");
    }
    out.push_str("      default { revert(0, 0) }\n");
    out.push_str("    }\n");
    out.push_str("  }\n");
    out.push_str("}\n");
    out
}

pub fn emit_abi_json_from_mir(mir: &MirModule) -> String {
    let mut entries = Vec::new();
    let mut seen_events = std::collections::BTreeSet::new();
    if let Some(init) = &mir.init {
        let inputs: Vec<String> = init
            .params
            .iter()
            .filter(|(_, t, _)| !is_singleton_param(mir, t))
            .map(|(n, t, _)| format!(r#"{{"name":"{}","type":"{}"}}"#, n, abi_type_name(t)))
            .collect();
        entries.push(format!(
            r#"  {{"type":"constructor","inputs":[{}],"stateMutability":"nonpayable"}}"#,
            inputs.join(",")
        ));
    }
    for func in &mir.functions {
        let inputs: Vec<String> = func
            .params
            .iter()
            .filter(|(_, t, _)| !is_singleton_param(mir, t))
            .map(|(n, t, _)| format!(r#"{{"name":"{}","type":"{}"}}"#, n, abi_type_name(t)))
            .collect();
        let outputs = if func.ret_ty == MirType::Unit {
            String::new()
        } else {
            format!(r#"{{"name":"","type":"{}"}}"#, abi_type_name(&func.ret_ty))
        };
        let state_mutability = if func.is_action { "nonpayable" } else { "view" };
        entries.push(format!(
            r#"  {{"type":"function","name":"{}","inputs":[{}],"outputs":[{}],"stateMutability":"{}"}}"#,
            func.name,
            inputs.join(","),
            outputs,
            state_mutability
        ));
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                if let MirStmt::Emit { event_name, args } = stmt {
                    if seen_events.insert(event_name.clone()) {
                        let ev_inputs: Vec<String> =
                            if let Some(ev) = mir.events.iter().find(|e| e.name == *event_name) {
                                ev.params
                                    .iter()
                                    .enumerate()
                                    .map(|(i, (n, t))| {
                                        format!(
                                            r#"{{"name":"{n}","type":"{}","indexed":{}}}"#,
                                            abi_type_name(t),
                                            ev.is_indexed(i)
                                        )
                                    })
                                    .collect()
                            } else {
                                args.iter()
                                    .enumerate()
                                    .map(|(i, _)| {
                                        format!(
                                            r#"{{"name":"arg{i}","type":"uint256","indexed":false}}"#
                                        )
                                    })
                                    .collect()
                            };
                        entries.push(format!(
                            r#"  {{"type":"event","name":"{}","inputs":[{}],"anonymous":false}}"#,
                            event_name,
                            ev_inputs.join(",")
                        ));
                    }
                }
            }
        }
    }
    for ev in &mir.events {
        if seen_events.insert(ev.name.clone()) {
            let ev_inputs: Vec<String> = ev
                .params
                .iter()
                .enumerate()
                .map(|(i, (n, t))| {
                    format!(
                        r#"{{"name":"{n}","type":"{}","indexed":{}}}"#,
                        abi_type_name(t),
                        ev.is_indexed(i)
                    )
                })
                .collect();
            entries.push(format!(
                r#"  {{"type":"event","name":"{}","inputs":[{}],"anonymous":false}}"#,
                ev.name,
                ev_inputs.join(",")
            ));
        }
    }
    format!("[\n{}\n]\n", entries.join(",\n"))
}

pub fn emit_abi_json(module: &ZirModule) -> String {
    let mut entries = Vec::new();
    for action in &module.actions {
        let inputs: Vec<String> = action
            .params
            .iter()
            .map(|p| format!(r#"{{"name":"{}","type":"{}"}}"#, p.name, p.ty))
            .collect();
        entries.push(format!(
            r#"  {{"type":"function","name":"{}","inputs":[{}],"auth":"{}"}}"#,
            action.name,
            inputs.join(","),
            action.auth
        ));
    }
    format!("[\n{}\n]\n", entries.join(",\n"))
}

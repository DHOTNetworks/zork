//! Pure-Rust, zero-dependency EVM bytecode assembler (Shanghai/Cancun-compatible).
//!
//! Emits deployable EVM initcode + runtime bytecode directly from `MirModule`
//! without shelling out to `solc`, while keeping `emit_yul_from_mir` as an
//! auditable Yul IR representation.

use std::collections::HashMap;

use zork_ir::mir::{MirBinOp, MirModule, MirStmt, MirTerminator, MirType, MirValue};

use crate::abi::{
    abi_encode_dynamic_words, abi_type_name, event_signature, event_topic, function_selector,
    is_dynamic_abi_type, StorageLayout, REENTRANCY_GUARD_SLOT,
};

/// Latest EVM opcode subset (includes Shanghai `PUSH0` and Cancun `TLOAD`/`TSTORE`/`MCOPY`).
#[derive(Debug, Clone)]
pub enum Op {
    Stop,
    Add,
    Mul,
    Sub,
    Div,
    Mod,
    Lt,
    Gt,
    Eq,
    IsZero,
    And,
    Or,
    Shr,
    /// EIP-7939 count leading zeros (Osaka)
    Clz,
    Keccak256,
    CalldataLoad,
    CalldataSize,
    CodeSize,
    CodeCopy,
    Caller,
    Timestamp,
    Pop,
    MLoad,
    MStore,
    SLoad,
    SStore,
    Jump,
    JumpI,
    JumpDest,
    /// EIP-1153 transient storage load (Cancun)
    TLoad,
    /// EIP-1153 transient storage store (Cancun)
    TStore,
    /// EIP-5656 memory copy (Cancun)
    MCopy,
    /// EIP-3855 push zero (Shanghai)
    Push0,
    Push1(u8),
    Push2(u16),
    Push4(u32),
    PushBytes(Vec<u8>),
    Dup1,
    Dup2,
    Dup3,
    Dup4,
    Swap1,
    Log1,
    Log2,
    Log3,
    Log4,
    Return,
    Revert,
    // Symbolic assembler pseudo-ops resolved in pass 2
    Label(&'static str),
    LabelDyn(String),
    PushLabel(&'static str),
    PushLabelDyn(String),
}

impl Op {
    fn byte_len(&self) -> usize {
        match self {
            Op::Label(_) | Op::LabelDyn(_) => 0,
            Op::PushLabel(_) | Op::PushLabelDyn(_) | Op::Push2(_) => 3, // PUSH2 + 2 bytes
            Op::Push1(_) => 2,
            Op::Push4(_) => 5,
            Op::PushBytes(b) => 1 + b.len(),
            _ => 1,
        }
    }

    fn encode(&self, labels: &HashMap<String, u16>, out: &mut Vec<u8>) {
        match self {
            Op::Stop => out.push(0x00),
            Op::Add => out.push(0x01),
            Op::Mul => out.push(0x02),
            Op::Sub => out.push(0x03),
            Op::Div => out.push(0x04),
            Op::Mod => out.push(0x06),
            Op::Lt => out.push(0x10),
            Op::Gt => out.push(0x11),
            Op::Eq => out.push(0x14),
            Op::IsZero => out.push(0x15),
            Op::And => out.push(0x16),
            Op::Or => out.push(0x17),
            Op::Shr => out.push(0x1c),
            Op::Clz => out.push(0x1e),
            Op::Keccak256 => out.push(0x20),
            Op::Caller => out.push(0x33),
            Op::CalldataLoad => out.push(0x35),
            Op::CalldataSize => out.push(0x36),
            Op::CodeSize => out.push(0x38),
            Op::CodeCopy => out.push(0x39),
            Op::Timestamp => out.push(0x42),
            Op::Pop => out.push(0x50),
            Op::MLoad => out.push(0x51),
            Op::MStore => out.push(0x52),
            Op::SLoad => out.push(0x54),
            Op::SStore => out.push(0x55),
            Op::Jump => out.push(0x56),
            Op::JumpI => out.push(0x57),
            Op::JumpDest => out.push(0x5b),
            Op::TLoad => out.push(0x5c),
            Op::TStore => out.push(0x5d),
            Op::MCopy => out.push(0x5e),
            Op::Push0 => out.push(0x5f),
            Op::Push1(v) => {
                out.push(0x60);
                out.push(*v);
            }
            Op::Push2(v) => {
                out.push(0x61);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Op::Push4(v) => {
                out.push(0x63);
                out.extend_from_slice(&v.to_be_bytes());
            }
            Op::PushBytes(b) => {
                assert!(!b.is_empty() && b.len() <= 32);
                out.push(0x5f + b.len() as u8);
                out.extend_from_slice(b);
            }
            Op::Dup1 => out.push(0x80),
            Op::Dup2 => out.push(0x81),
            Op::Dup3 => out.push(0x82),
            Op::Dup4 => out.push(0x83),
            Op::Swap1 => out.push(0x90),
            Op::Log1 => out.push(0xa1),
            Op::Log2 => out.push(0xa2),
            Op::Log3 => out.push(0xa3),
            Op::Log4 => out.push(0xa4),
            Op::Return => out.push(0xf3),
            Op::Revert => out.push(0xfd),
            Op::Label(_) | Op::LabelDyn(_) => {}
            Op::PushLabel(name) => {
                let off = *labels.get(*name).expect("undefined static label");
                out.push(0x61);
                out.extend_from_slice(&off.to_be_bytes());
            }
            Op::PushLabelDyn(name) => {
                let off = *labels.get(name).expect("undefined dynamic label");
                out.push(0x61);
                out.extend_from_slice(&off.to_be_bytes());
            }
        }
    }
}

/// Assembles a slice of `Op`s into raw EVM bytecode using a 2-pass label resolver.
pub fn assemble(ops: &[Op]) -> Vec<u8> {
    let mut labels = HashMap::new();
    let mut offset = 0usize;
    for op in ops {
        match op {
            Op::Label(name) => {
                labels.insert((*name).to_string(), offset as u16);
            }
            Op::LabelDyn(name) => {
                labels.insert(name.clone(), offset as u16);
            }
            _ => offset += op.byte_len(),
        }
    }
    let mut bytes = Vec::with_capacity(offset);
    for op in ops {
        op.encode(&labels, &mut bytes);
    }
    bytes
}

fn push_u64(v: u64) -> Op {
    if v == 0 {
        Op::Push0
    } else if v <= 0xff {
        Op::Push1(v as u8)
    } else if v <= 0xffff {
        Op::Push2(v as u16)
    } else {
        let be = v.to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
        Op::PushBytes(be[first_nz..].to_vec())
    }
}

fn push_bytes_trimmed(bytes: &[u8]) -> Op {
    let first_nz = match bytes.iter().position(|&b| b != 0) {
        Some(i) => i,
        None => return Op::Push0,
    };
    let trimmed = &bytes[first_nz..];
    if trimmed.len() == 1 {
        Op::Push1(trimmed[0])
    } else if trimmed.len() == 2 {
        Op::Push2(u16::from_be_bytes([trimmed[0], trimmed[1]]))
    } else if trimmed.len() <= 32 {
        Op::PushBytes(trimmed.to_vec())
    } else {
        Op::PushBytes(trimmed[trimmed.len() - 32..].to_vec())
    }
}

fn push_decimal(s: &str) -> Op {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let mut h = hex.replace('_', "");
        if h.is_empty() {
            return Op::Push0;
        }
        if h.len() % 2 == 1 {
            h.insert(0, '0');
        }
        let mut bytes = Vec::with_capacity(h.len() / 2);
        for chunk in h.as_bytes().chunks(2) {
            if let Ok(pair) = std::str::from_utf8(chunk) {
                if let Ok(b) = u8::from_str_radix(pair, 16) {
                    bytes.push(b);
                } else {
                    return Op::Push0;
                }
            }
        }
        return push_bytes_trimmed(&bytes);
    }
    let clean = s.replace('_', "");
    if let Ok(v) = clean.parse::<u64>() {
        return push_u64(v);
    }
    // Parse arbitrary decimal integer up to 256 bits (big-endian 32 bytes).
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return Op::Push0;
    }
    let mut acc = [0u8; 32];
    for ch in clean.bytes() {
        let digit = (ch - b'0') as u16;
        let mut carry = digit;
        for byte in acc.iter_mut().rev() {
            let val = (*byte as u16) * 10 + carry;
            *byte = (val & 0xff) as u8;
            carry = val >> 8;
        }
    }
    push_bytes_trimmed(&acc)
}

struct ValEnv<'a> {
    param_offsets: &'a HashMap<String, u64>,
    local_slots: &'a HashMap<String, u64>,
    locals_in_memory: bool,
    rec_params: &'a HashMap<String, String>,
    scratch_off: u64,
    in_init: bool,
    label_counter: &'a mut usize,
}

/// Pops `[..., key, base_slot]` and pushes `keccak256(abi.encode(key, base_slot))`
/// using `mem[scratch_off..scratch_off+64]`.
fn emit_map_slot_ops(scratch_off: u64, ops: &mut Vec<Op>) {
    ops.push(push_u64(scratch_off + 32));
    ops.push(Op::MStore);
    ops.push(push_u64(scratch_off));
    ops.push(Op::MStore);
    ops.push(Op::Push1(64));
    ops.push(push_u64(scratch_off));
    ops.push(Op::Keccak256);
}

fn emit_target_slot_ops(
    val: &MirValue,
    env: &mut ValEnv<'_>,
    layout: &mut StorageLayout,
    ops: &mut Vec<Op>,
) {
    match val {
        MirValue::Index { base, index } => {
            emit_target_slot_ops(base, env, layout, ops);
            emit_val_ops(index, env, layout, ops);
            ops.push(Op::Swap1);
            emit_map_slot_ops(env.scratch_off, ops);
        }
        MirValue::Field { base, field } => {
            if let Some(rec_name) = env.rec_params.get(base).cloned() {
                let base_slot = layout.slot_of_field(&rec_name, field);
                if let Some(&off) = env.param_offsets.get(base) {
                    ops.push(push_u64(off));
                    ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
                } else {
                    ops.push(Op::Push0);
                }
                ops.push(push_u64(base_slot));
                emit_map_slot_ops(env.scratch_off, ops);
            } else if env.in_init && layout.record_names.contains(base) {
                let base_slot = layout.slot_of_field(base, field);
                ops.push(Op::Push0);
                ops.push(push_u64(base_slot));
                emit_map_slot_ops(env.scratch_off, ops);
            } else {
                let slot = layout.slot_of_field(base, field);
                ops.push(push_u64(slot));
            }
        }
        MirValue::Local(n) => {
            let slot = env.local_slots.get(n).copied().unwrap_or_else(|| layout.slot_of(n));
            ops.push(push_u64(slot));
        }
        _ => ops.push(Op::Push1(1)),
    }
}

fn emit_res_slot_ops(
    val: &MirValue,
    env: &mut ValEnv<'_>,
    layout: &mut StorageLayout,
    ops: &mut Vec<Op>,
) {
    match val {
        MirValue::Local(n) => {
            if let Some(rec_name) = env.rec_params.get(n).cloned() {
                let base_slot = layout.slot_of_field(&rec_name, "amount");
                if let Some(&off) = env.param_offsets.get(n) {
                    ops.push(push_u64(off));
                    ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
                } else {
                    ops.push(Op::Push0);
                }
                ops.push(push_u64(base_slot));
                emit_map_slot_ops(env.scratch_off, ops);
            } else {
                ops.push(push_u64(layout.slot_of_field(n, "amount")));
            }
        }
        MirValue::Field { .. } | MirValue::Index { .. } => {
            emit_target_slot_ops(val, env, layout, ops);
        }
        _ => ops.push(Op::Push1(1)),
    }
}

impl<'a> ValEnv<'a> {
    fn revert_label(&self) -> &'static str {
        if self.in_init {
            "init_revert"
        } else {
            "revert_err"
        }
    }
}

fn emit_binop_ops(
    op: MirBinOp,
    lhs: &MirValue,
    rhs: &MirValue,
    env: &mut ValEnv<'_>,
    layout: &mut StorageLayout,
    ops: &mut Vec<Op>,
) {
    emit_val_ops(rhs, env, layout, ops);
    emit_val_ops(lhs, env, layout, ops);
    // Stack top: [..., rhs, lhs]
    let rev = env.revert_label();
    match op {
        MirBinOp::Add => {
            ops.push(Op::Add);
            ops.push(Op::Dup1);
            emit_val_ops(lhs, env, layout, ops);
            ops.push(Op::Swap1);
            ops.push(Op::Lt);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
        }
        MirBinOp::Sub => {
            ops.push(Op::Dup2);
            ops.push(Op::Dup2);
            ops.push(Op::Lt);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            ops.push(Op::Sub);
        }
        MirBinOp::Mul => {
            let id = *env.label_counter;
            *env.label_counter += 1;
            let ok_label = format!("mul_ok_{id}");
            ops.push(Op::Dup2);
            ops.push(Op::Dup2);
            ops.push(Op::Mul);
            ops.push(Op::Dup2);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabelDyn(ok_label.clone()));
            ops.push(Op::JumpI);
            ops.push(Op::Dup1);
            ops.push(Op::Dup3);
            ops.push(Op::Swap1);
            ops.push(Op::Div);
            ops.push(Op::Dup4);
            ops.push(Op::Eq);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            ops.push(Op::LabelDyn(ok_label));
            ops.push(Op::JumpDest);
            ops.push(Op::Swap1);
            ops.push(Op::Pop);
            ops.push(Op::Swap1);
            ops.push(Op::Pop);
        }
        MirBinOp::Div => {
            ops.push(Op::Dup2);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            ops.push(Op::Div);
        }
        MirBinOp::Rem => {
            ops.push(Op::Dup2);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            ops.push(Op::Mod);
        }
        MirBinOp::Eq => ops.push(Op::Eq),
        MirBinOp::NotEq => {
            ops.push(Op::Eq);
            ops.push(Op::IsZero);
        }
        MirBinOp::Lt => ops.push(Op::Lt),
        MirBinOp::LtEq => {
            ops.push(Op::Gt);
            ops.push(Op::IsZero);
        }
        MirBinOp::Gt => ops.push(Op::Gt),
        MirBinOp::GtEq => {
            ops.push(Op::Lt);
            ops.push(Op::IsZero);
        }
        MirBinOp::And => {
            ops.push(Op::IsZero);
            ops.push(Op::IsZero);
            ops.push(Op::Swap1);
            ops.push(Op::IsZero);
            ops.push(Op::IsZero);
            ops.push(Op::And);
        }
        MirBinOp::Or => {
            ops.push(Op::IsZero);
            ops.push(Op::IsZero);
            ops.push(Op::Swap1);
            ops.push(Op::IsZero);
            ops.push(Op::IsZero);
            ops.push(Op::Or);
        }
    }
}

/// Emits a value expression onto the top of the EVM stack.
fn emit_val_ops(
    val: &MirValue,
    env: &mut ValEnv<'_>,
    layout: &mut StorageLayout,
    ops: &mut Vec<Op>,
) {
    match val {
        MirValue::Bool(true) => ops.push(Op::Push1(1)),
        MirValue::Bool(false) => ops.push(Op::Push0),
        MirValue::Int(s) => ops.push(push_decimal(s)),
        MirValue::Caller | MirValue::Owner => ops.push(Op::Caller),
        MirValue::Local(n) if n == "expr" => ops.push(Op::Push1(1)),
        MirValue::Local(n) => {
            if let Some(&off) = env.param_offsets.get(n) {
                ops.push(push_u64(off));
                ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
            } else if let Some(&slot) = env.local_slots.get(n) {
                ops.push(push_u64(slot));
                ops.push(if env.locals_in_memory { Op::MLoad } else { Op::SLoad });
            } else {
                let slot = layout.slot_of(n);
                ops.push(push_u64(slot));
                ops.push(Op::SLoad);
            }
        }
        MirValue::Field { .. } | MirValue::Index { .. } => {
            emit_target_slot_ops(val, env, layout, ops);
            ops.push(Op::SLoad);
        }
        MirValue::MapLiteral(_) => ops.push(Op::Push0),
        MirValue::Not(inner) => {
            emit_val_ops(inner, env, layout, ops);
            ops.push(Op::IsZero);
        }
        MirValue::Binary { op, lhs, rhs } => {
            emit_binop_ops(*op, lhs, rhs, env, layout, ops);
        }
        MirValue::Str(s) => {
            let hash = crate::abi::keccak256(s.as_bytes());
            ops.push(push_bytes_trimmed(&hash));
        }
    }
}

/// Supported EVM hardfork targets (latest: Osaka).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvmVersion {
    Shanghai,
    Cancun,
    Osaka,
}

impl EvmVersion {
    pub fn uses_transient_guard(self) -> bool {
        matches!(self, EvmVersion::Cancun | EvmVersion::Osaka)
    }

    pub fn from_str_name(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "shanghai" => EvmVersion::Shanghai,
            "cancun" => EvmVersion::Cancun,
            _ => EvmVersion::Osaka,
        }
    }
}

/// Compiles a `MirModule` directly into deployable EVM bytecode (initcode + runtime).
/// Uses standard `SLOAD`/`SSTORE` reentrancy guard for universal L1/L2 compatibility.
pub fn assemble_mir_to_evm(mir: &MirModule) -> Vec<u8> {
    assemble_mir_to_evm_with_options(mir, false)
}

/// Compiles a `MirModule` directly into deployable EVM bytecode with optional
/// Cancun EIP-1153 transient storage (`TLOAD`/`TSTORE`) reentrancy guard.
pub fn assemble_mir_to_evm_with_options(mir: &MirModule, use_transient_guard: bool) -> Vec<u8> {
    let mut layout = StorageLayout::from_mir(mir);

    // 1. Assemble runtime bytecode
    let mut rt: Vec<Op> = Vec::new();

    // Revert if calldatasize() < 4
    rt.push(Op::Push1(4));
    rt.push(Op::CalldataSize);
    rt.push(Op::Lt);
    rt.push(Op::PushLabel("revert_err"));
    rt.push(Op::JumpI);

    // Load 4-byte function selector: shr(224, calldataload(0))
    rt.push(Op::Push0);
    rt.push(Op::CalldataLoad);
    rt.push(Op::Push1(224));
    rt.push(Op::Shr);

    // Dispatch table
    for (idx, func) in mir.functions.iter().enumerate() {
        let param_tys: Vec<String> = func.params.iter().map(|(_, t, _)| abi_type_name(t)).collect();
        let sig = format!("{}({})", func.name, param_tys.join(","));
        let sel = function_selector(&sig);
        rt.push(Op::Dup1);
        rt.push(Op::Push4(sel));
        rt.push(Op::Eq);
        rt.push(Op::PushLabelDyn(format!("fn_{idx}")));
        rt.push(Op::JumpI);
    }

    // Chainlink checkUpkeep(bytes) if any automated action exists
    let has_auto = mir.functions.iter().any(|f| f.automated);
    if has_auto {
        rt.push(Op::Dup1);
        rt.push(Op::Push4(function_selector("checkUpkeep(bytes)")));
        rt.push(Op::Eq);
        rt.push(Op::PushLabel("check_upkeep"));
        rt.push(Op::JumpI);
    }

    // Default revert
    rt.push(Op::PushLabel("revert_err"));
    rt.push(Op::Jump);

    // Function bodies
    let mut rt_label_counter = 0usize;
    for (idx, func) in mir.functions.iter().enumerate() {
        rt.push(Op::LabelDyn(format!("fn_{idx}")));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop); // pop selector

        // Reentrancy guard enter (slot 0 — SLOAD/SSTORE by default, TLOAD/TSTORE for Cancun EIP-1153)
        // Skip for read-only views so STATICCALL never attempts a state write.
        if func.is_action {
            rt.push(push_u64(REENTRANCY_GUARD_SLOT));
            rt.push(if use_transient_guard { Op::TLoad } else { Op::SLoad });
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
            rt.push(Op::Push1(1));
            rt.push(push_u64(REENTRANCY_GUARD_SLOT));
            rt.push(if use_transient_guard { Op::TStore } else { Op::SStore });
        }

        // Calldata bounds check
        let min_size = (4 + func.params.len() * 32) as u64;
        if !func.params.is_empty() {
            rt.push(push_u64(min_size));
            rt.push(Op::CalldataSize);
            rt.push(Op::Lt);
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
        }

        // Map parameter names to calldata byte offsets
        let mut param_offsets = HashMap::new();
        for (i, (pname, _, _)) in func.params.iter().enumerate() {
            param_offsets.insert(pname.clone(), (4 + i * 32) as u64);
        }
        let mut local_slots: HashMap<String, u64> = HashMap::new();
        let locals_in_memory = !func.is_action;
        let mut next_local_mem: u64 = 0x80;
        let rec_params = StorageLayout::record_params_of(func);
        let mut env = ValEnv {
            param_offsets: &param_offsets,
            local_slots: &local_slots,
            locals_in_memory,
            rec_params: &rec_params,
            scratch_off: 0,
            in_init: false,
            label_counter: &mut rt_label_counter,
        };

        // Mandatory auth check + zero-address bypass guard
        if let Some(auth) = &func.auth_check {
            match auth {
                MirValue::Bool(true) | MirValue::Caller => {}
                other => {
                    // if iszero(caller()) revert
                    rt.push(Op::Caller);
                    rt.push(Op::IsZero);
                    rt.push(Op::PushLabel("revert_err"));
                    rt.push(Op::JumpI);
                    // if iszero(eq(caller(), expected)) revert
                    emit_val_ops(other, &mut env, &mut layout, &mut rt);
                    rt.push(Op::Caller);
                    rt.push(Op::Eq);
                    rt.push(Op::IsZero);
                    rt.push(Op::PushLabel("revert_err"));
                    rt.push(Op::JumpI);
                }
            }
        }

        // Automated keeper timestamp guard
        if func.automated {
            let last_slot = layout.slot_of_field(&func.name, "last_run");
            rt.push(push_u64(last_slot));
            rt.push(Op::SLoad);
            rt.push(Op::Timestamp);
            rt.push(Op::Lt);
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
            if let Some(iv) = &func.automated_interval {
                emit_val_ops(iv, &mut env, &mut layout, &mut rt);
                rt.push(Op::Timestamp);
                rt.push(Op::Add);
                rt.push(Op::Dup1);
                rt.push(Op::Timestamp);
                rt.push(Op::Swap1);
                rt.push(Op::Lt);
                rt.push(Op::PushLabel("revert_err"));
                rt.push(Op::JumpI);
            } else {
                rt.push(Op::Timestamp);
            }
            rt.push(push_u64(last_slot));
            rt.push(Op::SStore);
        }

        // Lower statements
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::Require { cond, .. } => {
                        emit_val_ops(cond, &mut env, &mut layout, &mut rt);
                        rt.push(Op::IsZero);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                    }
                    MirStmt::Assign { target: MirValue::Local(n), value } if locals_in_memory => {
                        emit_val_ops(value, &mut env, &mut layout, &mut rt);
                        let mem_off = *local_slots.entry(n.clone()).or_insert_with(|| {
                            let off = next_local_mem;
                            next_local_mem += 32;
                            off
                        });
                        rt.push(push_u64(mem_off));
                        rt.push(Op::MStore);
                        env = ValEnv {
                            param_offsets: &param_offsets,
                            local_slots: &local_slots,
                            locals_in_memory,
                            rec_params: &rec_params,
                            scratch_off: 0,
                            in_init: false,
                            label_counter: &mut rt_label_counter,
                        };
                    }
                    MirStmt::Assign { target, value } => {
                        emit_val_ops(value, &mut env, &mut layout, &mut rt);
                        emit_target_slot_ops(target, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SStore);
                    }
                    MirStmt::CheckedBinOp { dst, op, lhs, rhs, .. } => {
                        emit_binop_ops(*op, lhs, rhs, &mut env, &mut layout, &mut rt);
                        if locals_in_memory {
                            let mem_off = *local_slots.entry(dst.clone()).or_insert_with(|| {
                                let off = next_local_mem;
                                next_local_mem += 32;
                                off
                            });
                            rt.push(push_u64(mem_off));
                            rt.push(Op::MStore);
                        } else {
                            let dst_slot = layout.slot_of_field(&func.name, dst);
                            rt.push(push_u64(dst_slot));
                            rt.push(Op::SStore);
                            local_slots.insert(dst.clone(), dst_slot);
                        }
                        env = ValEnv {
                            param_offsets: &param_offsets,
                            local_slots: &local_slots,
                            locals_in_memory,
                            rec_params: &rec_params,
                            scratch_off: 0,
                            in_init: false,
                            label_counter: &mut rt_label_counter,
                        };
                    }
                    MirStmt::Transfer { amount, from, to } => {
                        // if gt(amount, sload(from_slot)) revert
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        rt.push(Op::Gt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        // sload(from_slot) - amount -> sstore(from_slot)
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Sub);
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SStore);
                        // safeAdd: sload(to_slot) + amount -> sstore(to_slot)
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Add);
                        rt.push(Op::Dup1);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Swap1);
                        rt.push(Op::Lt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SStore);
                    }
                    MirStmt::Mint { amount, to } => {
                        // safeAdd: sum = to_bal + amount; if sum < to_bal -> revert
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Add);
                        rt.push(Op::Dup1);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Swap1);
                        rt.push(Op::Lt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        emit_res_slot_ops(to, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SStore);
                    }
                    MirStmt::Burn { amount, from } => {
                        // safeSub: if from_bal < amount -> revert
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        rt.push(Op::Gt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        emit_val_ops(amount, &mut env, &mut layout, &mut rt);
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SLoad);
                        rt.push(Op::Sub);
                        emit_res_slot_ops(from, &mut env, &mut layout, &mut rt);
                        rt.push(Op::SStore);
                    }
                    MirStmt::Emit { event_name, args } => {
                        let sig = event_signature(event_name, mir);
                        let topic = event_topic(&sig);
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
                        // ABI-encode non-indexed arguments at mem[0x80..] with dynamic head/tail offsets
                        let mut tail_off = (data_args.len() as u64) * 32;
                        for (i, (arg, is_dyn)) in data_args.iter().enumerate() {
                            let head_off = 0x80 + (i as u64) * 32;
                            if *is_dyn {
                                rt.push(push_u64(tail_off));
                                rt.push(push_u64(head_off));
                                rt.push(Op::MStore);
                                let tail_abs = 0x80 + tail_off;
                                match arg {
                                    MirValue::Str(s) => {
                                        let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                        rt.push(push_u64(len as u64));
                                        rt.push(push_u64(tail_abs));
                                        rt.push(Op::MStore);
                                        for (wi, word) in words.iter().enumerate() {
                                            rt.push(push_bytes_trimmed(word));
                                            rt.push(push_u64(tail_abs + 32 + (wi as u64) * 32));
                                            rt.push(Op::MStore);
                                        }
                                        tail_off += 32 + (words.len() as u64) * 32;
                                    }
                                    _ => {
                                        rt.push(push_u64(32));
                                        rt.push(push_u64(tail_abs));
                                        rt.push(Op::MStore);
                                        emit_val_ops(arg, &mut env, &mut layout, &mut rt);
                                        rt.push(push_u64(tail_abs + 32));
                                        rt.push(Op::MStore);
                                        tail_off += 64;
                                    }
                                }
                            } else {
                                emit_val_ops(arg, &mut env, &mut layout, &mut rt);
                                rt.push(push_u64(head_off));
                                rt.push(Op::MStore);
                            }
                        }
                        // Push indexed topics in reverse order, then topic0, size, offset
                        for arg in indexed_args.iter().rev() {
                            emit_val_ops(arg, &mut env, &mut layout, &mut rt);
                        }
                        rt.push(push_bytes_trimmed(&topic));
                        if data_args.is_empty() {
                            rt.push(Op::Push0);
                            rt.push(Op::Push0);
                        } else {
                            rt.push(push_u64(tail_off));
                            rt.push(push_u64(0x80));
                        }
                        let log_op = match indexed_args.len() {
                            0 => Op::Log1,
                            1 => Op::Log2,
                            2 => Op::Log3,
                            _ => Op::Log4,
                        };
                        rt.push(log_op);
                    }
                    _ => {}
                }
            }
        }

        // Reentrancy guard exit
        if func.is_action {
            rt.push(Op::Push0);
            rt.push(push_u64(REENTRANCY_GUARD_SLOT));
            rt.push(if use_transient_guard { Op::TStore } else { Op::SStore });
        }

        if func.ret_ty != MirType::Unit {
            if let Some(MirTerminator::Return(Some(v))) = func.blocks.last().map(|b| &b.terminator) {
                emit_val_ops(v, &mut env, &mut layout, &mut rt);
            } else {
                rt.push(Op::Push1(1));
            }
            rt.push(Op::Push0);
            rt.push(Op::MStore);
            rt.push(Op::Push1(32));
            rt.push(Op::Push0);
            rt.push(Op::Return);
        } else {
            rt.push(Op::Stop);
        }
    }

    if has_auto {
        rt.push(Op::Label("check_upkeep"));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop);
        rt.push(Op::Push1(1));
        rt.push(Op::Push0);
        rt.push(Op::MStore);
        rt.push(Op::Push1(32));
        rt.push(Op::Push0);
        rt.push(Op::Return);
    }

    rt.push(Op::Label("revert_err"));
    rt.push(Op::JumpDest);
    rt.push(Op::Push0);
    rt.push(Op::Push0);
    rt.push(Op::Revert);

    let runtime_bytes = assemble(&rt);

    // 2. Assemble initcode (constructor + copy runtime)
    let mut init_ops: Vec<Op> = Vec::new();
    let mut init_label_counter = 0usize;
    if let Some(init) = &mir.init {
        let mut init_offsets = HashMap::new();
        if !init.params.is_empty() {
            let args_bytes = (init.params.len() * 32) as u64;
            // codecopy(0, sub(codesize(), args_bytes), args_bytes)
            init_ops.push(push_u64(args_bytes));
            init_ops.push(push_u64(args_bytes));
            init_ops.push(Op::CodeSize);
            init_ops.push(Op::Sub);
            init_ops.push(Op::Push0);
            init_ops.push(Op::CodeCopy);

            for (i, (pname, pty, _)) in init.params.iter().enumerate() {
                let off = (i * 32) as u64;
                init_offsets.insert(pname.clone(), off);
                if *pty == MirType::Address {
                    init_ops.push(push_u64(off));
                    init_ops.push(Op::MLoad);
                    init_ops.push(Op::IsZero);
                    init_ops.push(Op::PushLabel("init_revert"));
                    init_ops.push(Op::JumpI);
                }
            }
        }

        let init_local_slots: HashMap<String, u64> = HashMap::new();
        let init_rec_params = StorageLayout::record_params_of(init);
        let init_scratch = ((init.params.len() * 32) as u64).max(64);
        let mut init_env = ValEnv {
            param_offsets: &init_offsets,
            local_slots: &init_local_slots,
            locals_in_memory: false,
            rec_params: &init_rec_params,
            scratch_off: init_scratch,
            in_init: true,
            label_counter: &mut init_label_counter,
        };

        for bb in &init.blocks {
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::Require { cond, .. } => {
                        emit_val_ops(cond, &mut init_env, &mut layout, &mut init_ops);
                        init_ops.push(Op::IsZero);
                        init_ops.push(Op::PushLabel("init_revert"));
                        init_ops.push(Op::JumpI);
                    }
                    MirStmt::Assign { target, value } => {
                        emit_val_ops(value, &mut init_env, &mut layout, &mut init_ops);
                        emit_target_slot_ops(target, &mut init_env, &mut layout, &mut init_ops);
                        init_ops.push(Op::SStore);
                    }
                    _ => {}
                }
            }
        }
    } else {
        // Default: record deployer as authority in slot 1
        init_ops.push(Op::Caller);
        init_ops.push(Op::Push1(1));
        init_ops.push(Op::SStore);
    }

    // Reserve fixed placeholder for initcode length using Push2
    let rt_len = runtime_bytes.len() as u16;
    init_ops.push(Op::Push2(rt_len));
    init_ops.push(Op::PushLabel("runtime_start"));
    init_ops.push(Op::Push0);
    init_ops.push(Op::CodeCopy);
    init_ops.push(Op::Push2(rt_len));
    init_ops.push(Op::Push0);
    init_ops.push(Op::Return);

    init_ops.push(Op::Label("init_revert"));
    init_ops.push(Op::JumpDest);
    init_ops.push(Op::Push0);
    init_ops.push(Op::Push0);
    init_ops.push(Op::Revert);

    init_ops.push(Op::Label("runtime_start"));

    let mut full = assemble(&init_ops);
    full.extend_from_slice(&runtime_bytes);
    full
}

/// Returns the deployable EVM bytecode as a lowercase hex string (no `0x` prefix).
pub fn assemble_mir_to_evm_hex(mir: &MirModule) -> String {
    assemble_mir_to_evm_hex_with_options(mir, false)
}

/// Returns the deployable EVM bytecode hex string with optional Cancun transient guard.
pub fn assemble_mir_to_evm_hex_with_options(mir: &MirModule, use_transient_guard: bool) -> String {
    let bytes = assemble_mir_to_evm_with_options(mir, use_transient_guard);
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

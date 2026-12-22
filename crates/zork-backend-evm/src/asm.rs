//! Pure-Rust, zero-dependency EVM bytecode assembler (Shanghai/Cancun-compatible).
//!
//! Emits deployable EVM initcode + runtime bytecode directly from `MirModule`
//! without shelling out to `solc`, while keeping `emit_yul_from_mir` as an
//! auditable Yul IR representation.

use std::collections::{BTreeSet, HashMap, HashSet};

use zork_ir::mir::{MirBinOp, MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};

use crate::abi::{
    abi_encode_dynamic_words, abi_type_name, event_signature, event_topic, function_selector,
    is_dynamic_abi_type, is_singleton_param, parse_int_256_be, ModuleTypeInfo, StorageLayout,
    OWNER_SLOT, REENTRANCY_GUARD_SLOT,
};

/// Latest EVM opcode subset (includes Shanghai `PUSH0` and Cancun `TLOAD`/`TSTORE`/`MCOPY`).
#[derive(Debug, Clone)]
pub enum Op {
    Stop,
    Add,
    Mul,
    Sub,
    Div,
    SDiv,
    Mod,
    SMod,
    SignExtend,
    Lt,
    Gt,
    SLt,
    SGt,
    Eq,
    IsZero,
    And,
    Or,
    Xor,
    Not,
    Shl,
    Shr,
    /// EIP-7939 count leading zeros (Osaka)
    Clz,
    Keccak256,
    CalldataLoad,
    CalldataSize,
    CodeSize,
    CodeCopy,
    Caller,
    CallValue,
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
    Swap2,
    Swap3,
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
            Op::SDiv => out.push(0x05),
            Op::Mod => out.push(0x06),
            Op::SMod => out.push(0x07),
            Op::SignExtend => out.push(0x0b),
            Op::Lt => out.push(0x10),
            Op::Gt => out.push(0x11),
            Op::SLt => out.push(0x12),
            Op::SGt => out.push(0x13),
            Op::Eq => out.push(0x14),
            Op::IsZero => out.push(0x15),
            Op::And => out.push(0x16),
            Op::Or => out.push(0x17),
            Op::Xor => out.push(0x18),
            Op::Not => out.push(0x19),
            Op::Shl => out.push(0x1b),
            Op::Shr => out.push(0x1c),
            Op::Clz => out.push(0x1e),
            Op::Keccak256 => out.push(0x20),
            Op::Caller => out.push(0x33),
            Op::CallValue => out.push(0x34),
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
            Op::Swap2 => out.push(0x91),
            Op::Swap3 => out.push(0x92),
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
    let bytes = parse_int_256_be(s);
    push_bytes_trimmed(&bytes)
}

struct ValEnv<'a> {
    func_name: &'a str,
    param_offsets: &'a HashMap<String, u64>,
    mem_locals: &'a HashMap<String, u64>,
    storage_locals: &'a HashMap<String, u64>,
    rec_params: &'a HashMap<String, String>,
    singleton_records: &'a BTreeSet<String>,
    singleton_params: &'a HashSet<String>,
    type_info: &'a ModuleTypeInfo,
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
                if env.singleton_params.contains(base) {
                    ops.push(push_u64(base_slot));
                } else {
                    if let Some(&off) = env.param_offsets.get(base) {
                        ops.push(push_u64(off));
                        ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
                    } else {
                        ops.push(Op::Push0);
                    }
                    ops.push(push_u64(base_slot));
                    emit_map_slot_ops(env.scratch_off, ops);
                }
            } else if env.in_init && layout.record_names.contains(base) {
                let base_slot = layout.slot_of_field(base, field);
                if env.singleton_records.contains(base) {
                    ops.push(push_u64(base_slot));
                } else {
                    ops.push(Op::Push0);
                    ops.push(push_u64(base_slot));
                    emit_map_slot_ops(env.scratch_off, ops);
                }
            } else {
                let slot = layout.slot_of_field(base, field);
                ops.push(push_u64(slot));
            }
        }
        MirValue::Local(n) => {
            let slot = env
                .storage_locals
                .get(n)
                .copied()
                .or_else(|| layout.slots.get(n).copied())
                .unwrap_or_else(|| layout.slot_of_field(env.func_name, n));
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
                if env.singleton_params.contains(n) {
                    ops.push(push_u64(base_slot));
                } else {
                    if let Some(&off) = env.param_offsets.get(n) {
                        ops.push(push_u64(off));
                        ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
                    } else {
                        ops.push(Op::Push0);
                    }
                    ops.push(push_u64(base_slot));
                    emit_map_slot_ops(env.scratch_off, ops);
                }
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

    fn next_label(&mut self, prefix: &str) -> String {
        let id = *self.label_counter;
        *self.label_counter += 1;
        format!("{prefix}_{id}")
    }
}

fn int256_min_bytes() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0] = 0x80;
    b
}

fn emit_binop_ops(
    op: MirBinOp,
    lhs: &MirValue,
    rhs: &MirValue,
    signed: bool,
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
            if !signed {
                // Single-evaluation unsigned add:
                // [rhs, lhs] -> Dup1 -> [rhs, lhs, lhs] -> Swap2 -> [lhs, lhs, rhs]
                // -> Add -> [lhs, sum] -> Dup1 -> [lhs, sum, sum] -> Swap2 -> [sum, sum, lhs]
                // -> Swap1 -> [sum, lhs, sum] -> Lt (sum < lhs) -> JumpI(rev) -> [sum]
                ops.push(Op::Dup1);
                ops.push(Op::Swap2);
                ops.push(Op::Add);
                ops.push(Op::Dup1);
                ops.push(Op::Swap2);
                ops.push(Op::Swap1);
                ops.push(Op::Lt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
            } else {
                let neg_lbl = env.next_label("sadd_neg");
                let done_lbl = env.next_label("sadd_done");
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::Add);
                // [rhs, lhs, sum]
                ops.push(Op::Push0);
                ops.push(Op::Dup4);
                ops.push(Op::SLt);
                ops.push(Op::PushLabelDyn(neg_lbl.clone()));
                ops.push(Op::JumpI);
                // rhs >= 0 => overflow if sum <s lhs
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::SLt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::PushLabelDyn(done_lbl.clone()));
                ops.push(Op::Jump);
                // rhs < 0 => overflow if sum >s lhs
                ops.push(Op::LabelDyn(neg_lbl));
                ops.push(Op::JumpDest);
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::SGt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::LabelDyn(done_lbl));
                ops.push(Op::JumpDest);
                ops.push(Op::Swap2);
                ops.push(Op::Pop);
                ops.push(Op::Pop);
            }
        }
        MirBinOp::Sub => {
            if !signed {
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::Lt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::Sub);
            } else {
                let neg_lbl = env.next_label("ssub_neg");
                let done_lbl = env.next_label("ssub_done");
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::Sub);
                // [rhs, lhs, diff]
                ops.push(Op::Push0);
                ops.push(Op::Dup4);
                ops.push(Op::SLt);
                ops.push(Op::PushLabelDyn(neg_lbl.clone()));
                ops.push(Op::JumpI);
                // rhs >= 0 => overflow if diff >s lhs
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::SGt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::PushLabelDyn(done_lbl.clone()));
                ops.push(Op::Jump);
                // rhs < 0 => overflow if diff <s lhs
                ops.push(Op::LabelDyn(neg_lbl));
                ops.push(Op::JumpDest);
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::SLt);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::LabelDyn(done_lbl));
                ops.push(Op::JumpDest);
                ops.push(Op::Swap2);
                ops.push(Op::Pop);
                ops.push(Op::Pop);
            }
        }
        MirBinOp::Mul => {
            if !signed {
                let ok_label = env.next_label("mul_ok");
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
            } else {
                // Guard (-1) * INT256_MIN overflow
                ops.push(Op::PushBytes(vec![0xff; 32]));
                ops.push(Op::Dup2);
                ops.push(Op::Eq);
                ops.push(Op::PushBytes(int256_min_bytes()));
                ops.push(Op::Dup4);
                ops.push(Op::Eq);
                ops.push(Op::And);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);

                let ok_label = env.next_label("smul_ok");
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::Mul);
                ops.push(Op::Dup2);
                ops.push(Op::IsZero);
                ops.push(Op::PushLabelDyn(ok_label.clone()));
                ops.push(Op::JumpI);
                ops.push(Op::Dup2);
                ops.push(Op::Dup2);
                ops.push(Op::SDiv);
                ops.push(Op::Dup4);
                ops.push(Op::Eq);
                ops.push(Op::IsZero);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::LabelDyn(ok_label));
                ops.push(Op::JumpDest);
                ops.push(Op::Swap2);
                ops.push(Op::Pop);
                ops.push(Op::Pop);
            }
        }
        MirBinOp::Div => {
            ops.push(Op::Dup2);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            if signed {
                ops.push(Op::PushBytes(int256_min_bytes()));
                ops.push(Op::Dup2);
                ops.push(Op::Eq);
                ops.push(Op::PushBytes(vec![0xff; 32]));
                ops.push(Op::Dup4);
                ops.push(Op::Eq);
                ops.push(Op::And);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::SDiv);
            } else {
                ops.push(Op::Div);
            }
        }
        MirBinOp::Rem => {
            ops.push(Op::Dup2);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            ops.push(if signed { Op::SMod } else { Op::Mod });
        }
        MirBinOp::Eq => ops.push(Op::Eq),
        MirBinOp::NotEq => {
            ops.push(Op::Eq);
            ops.push(Op::IsZero);
        }
        MirBinOp::Lt => ops.push(if signed { Op::SLt } else { Op::Lt }),
        MirBinOp::LtEq => {
            ops.push(if signed { Op::SGt } else { Op::Gt });
            ops.push(Op::IsZero);
        }
        MirBinOp::Gt => ops.push(if signed { Op::SGt } else { Op::Gt }),
        MirBinOp::GtEq => {
            ops.push(if signed { Op::SLt } else { Op::Lt });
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
        MirValue::Caller => ops.push(Op::Caller),
        MirValue::Owner => {
            ops.push(push_u64(OWNER_SLOT));
            ops.push(Op::SLoad);
        }
        MirValue::Local(n) if n == "expr" => ops.push(Op::Push1(1)),
        MirValue::Local(n) if n == "timestamp" && !env.param_offsets.contains_key(n) => {
            ops.push(Op::Timestamp);
        }
        MirValue::Local(n) if env.singleton_params.contains(n) => {
            ops.push(Op::Push0);
        }
        MirValue::Local(n) => {
            if let Some(&off) = env.param_offsets.get(n) {
                ops.push(push_u64(off));
                ops.push(if env.in_init { Op::MLoad } else { Op::CalldataLoad });
            } else if let Some(&mem_off) = env.mem_locals.get(n) {
                ops.push(push_u64(mem_off));
                ops.push(Op::MLoad);
            } else if let Some(&slot) = env.storage_locals.get(n) {
                ops.push(push_u64(slot));
                ops.push(Op::SLoad);
            } else {
                let slot = layout
                    .slots
                    .get(n)
                    .copied()
                    .unwrap_or_else(|| layout.slot_of_field(env.func_name, n));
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
            let signed = env.type_info.is_signed_val(env.func_name, lhs, env.rec_params)
                || env.type_info.is_signed_val(env.func_name, rhs, env.rec_params);
            emit_binop_ops(*op, lhs, rhs, signed, env, layout, ops);
        }
        MirValue::Str(s) => {
            let hash = crate::abi::keccak256(s.as_bytes());
            ops.push(push_bytes_trimmed(&hash));
        }
    }
}

fn collect_fn_locals(
    func: &MirFunction,
    param_offsets: &HashMap<String, u64>,
    locals_in_memory: bool,
    start_mem: u64,
    layout: &mut StorageLayout,
) -> (HashMap<String, u64>, HashMap<String, u64>, u64) {
    let mut mem_locals: HashMap<String, u64> = HashMap::new();
    let mut storage_locals: HashMap<String, u64> = HashMap::new();
    let mut next_mem = start_mem;

    let mut register = |name: &str| {
        if param_offsets.contains_key(name) {
            return;
        }
        if locals_in_memory || name.starts_with("__tmp_") {
            mem_locals.entry(name.to_string()).or_insert_with(|| {
                let off = next_mem;
                next_mem += 32;
                off
            });
        } else {
            storage_locals
                .entry(name.to_string())
                .or_insert_with(|| layout.slot_of_field(&func.name, name));
        }
    };

    for bb in &func.blocks {
        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Assign {
                    target: MirValue::Local(n),
                    ..
                } => register(n),
                MirStmt::CheckedBinOp { dst, .. } => register(dst),
                _ => {}
            }
        }
    }

    (mem_locals, storage_locals, next_mem)
}

fn emit_param_validation(
    pname: &str,
    pty: &MirType,
    off: u64,
    in_init: bool,
    rev: &'static str,
    ops: &mut Vec<Op>,
) {
    let load_op = if in_init {
        Op::MLoad
    } else {
        Op::CalldataLoad
    };
    let _ = pname;
    match pty {
        MirType::Address => {
            ops.push(push_u64(off));
            ops.push(load_op.clone());
            ops.push(Op::Push1(160));
            ops.push(Op::Shr);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
            if in_init {
                ops.push(push_u64(off));
                ops.push(Op::MLoad);
                ops.push(Op::IsZero);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
            }
        }
        MirType::Bool => {
            ops.push(Op::Push1(1));
            ops.push(push_u64(off));
            ops.push(load_op);
            ops.push(Op::Gt);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
        }
        MirType::Uint(bits) | MirType::Amount { bits, .. } if *bits < 256 => {
            ops.push(push_u64(off));
            ops.push(load_op);
            ops.push(Op::Push1(*bits as u8));
            ops.push(Op::Shr);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
        }
        MirType::Int(bits) if *bits < 256 && *bits >= 8 && *bits % 8 == 0 => {
            let byte_idx = (*bits / 8 - 1) as u8;
            ops.push(push_u64(off));
            ops.push(load_op);
            ops.push(Op::Dup1);
            ops.push(Op::Push1(byte_idx));
            ops.push(Op::SignExtend);
            ops.push(Op::Eq);
            ops.push(Op::IsZero);
            ops.push(Op::PushLabel(rev));
            ops.push(Op::JumpI);
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_fn_blocks(
    mir: &MirModule,
    func: &MirFunction,
    block_prefix: &str,
    emit_scratch_base: u64,
    use_transient_guard: bool,
    env: &mut ValEnv<'_>,
    layout: &mut StorageLayout,
    ops: &mut Vec<Op>,
) {
    let rev = env.revert_label();
    let emit_guard_exit = |ops: &mut Vec<Op>| {
        if func.is_action {
            ops.push(Op::Push0);
            ops.push(push_u64(REENTRANCY_GUARD_SLOT));
            ops.push(if use_transient_guard {
                Op::TStore
            } else {
                Op::SStore
            });
        }
    };

    if func.blocks.is_empty() {
        if env.in_init {
            return;
        }
        emit_guard_exit(ops);
        if func.ret_ty != MirType::Unit {
            ops.push(Op::Push1(1));
            ops.push(Op::Push0);
            ops.push(Op::MStore);
            ops.push(Op::Push1(32));
            ops.push(Op::Push0);
            ops.push(Op::Return);
        } else {
            ops.push(Op::Stop);
        }
        return;
    }

    for bb in &func.blocks {
        ops.push(Op::LabelDyn(format!("{block_prefix}_{}", bb.id)));
        ops.push(Op::JumpDest);
        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Require { cond, .. } => {
                    emit_val_ops(cond, env, layout, ops);
                    ops.push(Op::IsZero);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                }
                MirStmt::Assign {
                    target: MirValue::Local(n),
                    value,
                } => {
                    emit_val_ops(value, env, layout, ops);
                    if let Some(&mem_off) = env.mem_locals.get(n) {
                        ops.push(push_u64(mem_off));
                        ops.push(Op::MStore);
                    } else {
                        let dst_slot = env
                            .storage_locals
                            .get(n)
                            .copied()
                            .unwrap_or_else(|| layout.slot_of_field(&func.name, n));
                        ops.push(push_u64(dst_slot));
                        ops.push(Op::SStore);
                    }
                }
                MirStmt::Assign { target, value } => {
                    emit_val_ops(value, env, layout, ops);
                    emit_target_slot_ops(target, env, layout, ops);
                    ops.push(Op::SStore);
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
                        env.type_info.is_signed_val(env.func_name, lhs, env.rec_params)
                            || env.type_info.is_signed_val(env.func_name, rhs, env.rec_params)
                    } else {
                        matches!(ty, MirType::Int(_))
                    };
                    emit_binop_ops(*op, lhs, rhs, signed, env, layout, ops);
                    match ty {
                        MirType::Uint(bits) | MirType::Amount { bits, .. }
                            if matches!(op, MirBinOp::Add | MirBinOp::Mul) && *bits < 256 =>
                        {
                            ops.push(Op::Dup1);
                            ops.push(Op::Push1(*bits as u8));
                            ops.push(Op::Shr);
                            ops.push(Op::PushLabel(rev));
                            ops.push(Op::JumpI);
                        }
                        MirType::Int(bits)
                            if matches!(
                                op,
                                MirBinOp::Add | MirBinOp::Sub | MirBinOp::Mul | MirBinOp::Div
                            ) && *bits < 256
                                && *bits >= 8
                                && *bits % 8 == 0 =>
                        {
                            let byte_idx = (*bits / 8 - 1) as u8;
                            ops.push(Op::Dup1);
                            ops.push(Op::Push1(byte_idx));
                            ops.push(Op::SignExtend);
                            ops.push(Op::Dup2);
                            ops.push(Op::Eq);
                            ops.push(Op::IsZero);
                            ops.push(Op::PushLabel(rev));
                            ops.push(Op::JumpI);
                        }
                        _ => {}
                    }
                    if let Some(&mem_off) = env.mem_locals.get(dst) {
                        ops.push(push_u64(mem_off));
                        ops.push(Op::MStore);
                    } else {
                        let dst_slot = env
                            .storage_locals
                            .get(dst)
                            .copied()
                            .unwrap_or_else(|| layout.slot_of_field(&func.name, dst));
                        ops.push(push_u64(dst_slot));
                        ops.push(Op::SStore);
                    }
                }
                MirStmt::Transfer { amount, from, to } => {
                    emit_val_ops(amount, env, layout, ops);
                    emit_res_slot_ops(from, env, layout, ops);
                    ops.push(Op::Dup1);
                    ops.push(Op::SLoad);
                    // Stack: [amt, from_slot, from_bal]
                    ops.push(Op::Dup3);
                    ops.push(Op::Dup2);
                    ops.push(Op::Lt);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    ops.push(Op::Dup3);
                    ops.push(Op::Swap1);
                    ops.push(Op::Sub);
                    ops.push(Op::Swap1);
                    ops.push(Op::SStore);
                    // Stack: [amt]
                    emit_res_slot_ops(to, env, layout, ops);
                    ops.push(Op::Dup1);
                    ops.push(Op::SLoad);
                    // Stack: [amt, to_slot, to_bal]
                    ops.push(Op::Dup1);
                    ops.push(Op::Swap3);
                    ops.push(Op::Add);
                    // Stack: [to_bal, to_slot, to_next]
                    ops.push(Op::Dup1);
                    ops.push(Op::Dup4);
                    ops.push(Op::Swap1);
                    ops.push(Op::Lt);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    if let Some(bits) =
                        env.type_info
                            .transfer_check_bits(env.func_name, amount, to, env.rec_params)
                    {
                        ops.push(Op::Dup1);
                        ops.push(Op::Push1(bits as u8));
                        ops.push(Op::Shr);
                        ops.push(Op::PushLabel(rev));
                        ops.push(Op::JumpI);
                    }
                    ops.push(Op::Swap1);
                    ops.push(Op::SStore);
                    ops.push(Op::Pop);
                }
                MirStmt::Mint { amount, to } => {
                    emit_val_ops(amount, env, layout, ops);
                    emit_res_slot_ops(to, env, layout, ops);
                    ops.push(Op::Dup1);
                    ops.push(Op::SLoad);
                    ops.push(Op::Dup1);
                    ops.push(Op::Swap3);
                    ops.push(Op::Add);
                    ops.push(Op::Dup1);
                    ops.push(Op::Dup4);
                    ops.push(Op::Swap1);
                    ops.push(Op::Lt);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    if let Some(bits) =
                        env.type_info
                            .transfer_check_bits(env.func_name, amount, to, env.rec_params)
                    {
                        ops.push(Op::Dup1);
                        ops.push(Op::Push1(bits as u8));
                        ops.push(Op::Shr);
                        ops.push(Op::PushLabel(rev));
                        ops.push(Op::JumpI);
                    }
                    ops.push(Op::Swap1);
                    ops.push(Op::SStore);
                    ops.push(Op::Pop);
                }
                MirStmt::Burn { amount, from } => {
                    emit_val_ops(amount, env, layout, ops);
                    emit_res_slot_ops(from, env, layout, ops);
                    ops.push(Op::Dup1);
                    ops.push(Op::SLoad);
                    ops.push(Op::Dup3);
                    ops.push(Op::Dup2);
                    ops.push(Op::Lt);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    ops.push(Op::Dup3);
                    ops.push(Op::Swap1);
                    ops.push(Op::Sub);
                    ops.push(Op::Swap1);
                    ops.push(Op::SStore);
                    ops.push(Op::Pop);
                }
                MirStmt::Create { type_name } => {
                    let count_slot = layout.slot_of_field("__count", type_name);
                    ops.push(push_u64(count_slot));
                    ops.push(Op::SLoad);
                    ops.push(Op::Dup1);
                    ops.push(Op::Push1(1));
                    ops.push(Op::Add);
                    ops.push(Op::Dup1);
                    ops.push(Op::Swap2);
                    ops.push(Op::Swap1);
                    ops.push(Op::Lt);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    ops.push(push_u64(count_slot));
                    ops.push(Op::SStore);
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
                    if is_singleton {
                        ops.push(push_u64(base_slot));
                    } else {
                        emit_val_ops(target, env, layout, ops);
                        ops.push(push_u64(base_slot));
                        emit_map_slot_ops(env.scratch_off, ops);
                    }
                    ops.push(Op::Dup1);
                    ops.push(Op::SLoad);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    ops.push(Op::Push1(1));
                    ops.push(Op::Swap1);
                    ops.push(Op::SStore);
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
                    let mut tail_off = (data_args.len() as u64) * 32;
                    for (i, (arg, is_dyn)) in data_args.iter().enumerate() {
                        let head_off = emit_scratch_base + (i as u64) * 32;
                        if *is_dyn {
                            ops.push(push_u64(tail_off));
                            ops.push(push_u64(head_off));
                            ops.push(Op::MStore);
                            let tail_abs = emit_scratch_base + tail_off;
                            match arg {
                                MirValue::Str(s) => {
                                    let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                    ops.push(push_u64(len as u64));
                                    ops.push(push_u64(tail_abs));
                                    ops.push(Op::MStore);
                                    for (wi, word) in words.iter().enumerate() {
                                        ops.push(push_bytes_trimmed(word));
                                        ops.push(push_u64(tail_abs + 32 + (wi as u64) * 32));
                                        ops.push(Op::MStore);
                                    }
                                    tail_off += 32 + (words.len() as u64) * 32;
                                }
                                _ => {
                                    ops.push(push_u64(32));
                                    ops.push(push_u64(tail_abs));
                                    ops.push(Op::MStore);
                                    emit_val_ops(arg, env, layout, ops);
                                    ops.push(push_u64(tail_abs + 32));
                                    ops.push(Op::MStore);
                                    tail_off += 64;
                                }
                            }
                        } else {
                            emit_val_ops(arg, env, layout, ops);
                            ops.push(push_u64(head_off));
                            ops.push(Op::MStore);
                        }
                    }
                    for arg in indexed_args.iter().rev() {
                        emit_val_ops(arg, env, layout, ops);
                    }
                    ops.push(push_bytes_trimmed(&topic));
                    if data_args.is_empty() {
                        ops.push(Op::Push0);
                        ops.push(Op::Push0);
                    } else {
                        ops.push(push_u64(tail_off));
                        ops.push(push_u64(emit_scratch_base));
                    }
                    let log_op = match indexed_args.len() {
                        0 => Op::Log1,
                        1 => Op::Log2,
                        2 => Op::Log3,
                        _ => Op::Log4,
                    };
                    ops.push(log_op);
                }
                MirStmt::ExternalCall { .. } => {}
            }
        }

        match &bb.terminator {
            MirTerminator::Jump(target) => {
                ops.push(Op::PushLabelDyn(format!("{block_prefix}_{target}")));
                ops.push(Op::Jump);
            }
            MirTerminator::Branch {
                cond,
                then_bb,
                else_bb,
            } => {
                emit_val_ops(cond, env, layout, ops);
                ops.push(Op::PushLabelDyn(format!("{block_prefix}_{then_bb}")));
                ops.push(Op::JumpI);
                ops.push(Op::PushLabelDyn(format!("{block_prefix}_{else_bb}")));
                ops.push(Op::Jump);
            }
            MirTerminator::Revert(_) => {
                ops.push(Op::PushLabel(rev));
                ops.push(Op::Jump);
            }
            MirTerminator::Return(val_opt) => {
                if env.in_init {
                    ops.push(Op::PushLabel("init_done"));
                    ops.push(Op::Jump);
                } else if func.ret_ty != MirType::Unit {
                    if is_dynamic_abi_type(&func.ret_ty) {
                        let total_len = match val_opt {
                            Some(MirValue::Str(s)) => {
                                ops.push(push_u64(0x20));
                                ops.push(Op::Push0);
                                ops.push(Op::MStore);
                                let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                ops.push(push_u64(len as u64));
                                ops.push(push_u64(32));
                                ops.push(Op::MStore);
                                for (wi, word) in words.iter().enumerate() {
                                    ops.push(push_bytes_trimmed(word));
                                    ops.push(push_u64(64 + (wi as u64) * 32));
                                    ops.push(Op::MStore);
                                }
                                64 + (words.len() as u64) * 32
                            }
                            _ => {
                                // Evaluate and store value at 64 before writing header
                                // at 0/32 because map lookups clobber scratch memory 0..64.
                                if let Some(v) = val_opt {
                                    emit_val_ops(v, env, layout, ops);
                                } else {
                                    ops.push(Op::Push0);
                                }
                                ops.push(push_u64(64));
                                ops.push(Op::MStore);
                                ops.push(push_u64(0x20));
                                ops.push(Op::Push0);
                                ops.push(Op::MStore);
                                ops.push(push_u64(32));
                                ops.push(push_u64(32));
                                ops.push(Op::MStore);
                                96
                            }
                        };
                        emit_guard_exit(ops);
                        ops.push(push_u64(total_len));
                        ops.push(Op::Push0);
                        ops.push(Op::Return);
                    } else {
                        if let Some(v) = val_opt {
                            emit_val_ops(v, env, layout, ops);
                        } else {
                            ops.push(Op::Push1(1));
                        }
                        ops.push(Op::Push0);
                        ops.push(Op::MStore);
                        emit_guard_exit(ops);
                        ops.push(Op::Push1(32));
                        ops.push(Op::Push0);
                        ops.push(Op::Return);
                    }
                } else {
                    emit_guard_exit(ops);
                    ops.push(Op::Stop);
                }
            }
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
    let type_info = ModuleTypeInfo::from_mir(mir);

    // 1. Assemble runtime bytecode
    let mut rt: Vec<Op> = vec![
        // Reject non-zero ETH value on all calls (nonpayable)
        Op::CallValue,
        Op::PushLabel("revert_err"),
        Op::JumpI,
        // Revert if calldatasize() < 4
        Op::Push1(4),
        Op::CalldataSize,
        Op::Lt,
        Op::PushLabel("revert_err"),
        Op::JumpI,
        // Load 4-byte function selector: shr(224, calldataload(0))
        Op::Push0,
        Op::CalldataLoad,
        Op::Push1(224),
        Op::Shr,
    ];

    // Dispatch table
    for (idx, func) in mir.functions.iter().enumerate() {
        let param_tys: Vec<String> = func
            .params
            .iter()
            .filter(|(_, t, _)| !is_singleton_param(mir, t))
            .map(|(_, t, _)| abi_type_name(t))
            .collect();
        let sig = format!("{}({})", func.name, param_tys.join(","));
        let sel = function_selector(&sig);
        rt.push(Op::Dup1);
        rt.push(Op::Push4(sel));
        rt.push(Op::Eq);
        rt.push(Op::PushLabelDyn(format!("fn_{idx}")));
        rt.push(Op::JumpI);
    }

    // Chainlink checkUpkeep(bytes) & performUpkeep(bytes) if any automated action exists
    let has_auto = mir.functions.iter().any(|f| f.automated);
    if has_auto {
        rt.push(Op::Dup1);
        rt.push(Op::Push4(function_selector("checkUpkeep(bytes)")));
        rt.push(Op::Eq);
        rt.push(Op::PushLabel("check_upkeep"));
        rt.push(Op::JumpI);
        rt.push(Op::Dup1);
        rt.push(Op::Push4(function_selector("performUpkeep(bytes)")));
        rt.push(Op::Eq);
        rt.push(Op::PushLabel("perform_upkeep"));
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
            rt.push(if use_transient_guard {
                Op::TLoad
            } else {
                Op::SLoad
            });
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
            rt.push(Op::Push1(1));
            rt.push(push_u64(REENTRANCY_GUARD_SLOT));
            rt.push(if use_transient_guard {
                Op::TStore
            } else {
                Op::SStore
            });
        }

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

        // Calldata bounds check
        let min_size = (4 + abi_params.len() * 32) as u64;
        if !abi_params.is_empty() {
            rt.push(push_u64(min_size));
            rt.push(Op::CalldataSize);
            rt.push(Op::Lt);
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
        }

        // Map parameter names to calldata byte offsets and enforce ABI bit-width bounds
        let mut param_offsets = HashMap::new();
        for (i, (pname, pty, _)) in abi_params.iter().enumerate() {
            let off = (4 + i * 32) as u64;
            param_offsets.insert(pname.clone(), off);
            emit_param_validation(pname, pty, off, false, "revert_err", &mut rt);
        }

        let locals_in_memory = !func.is_action;
        let (mem_locals, storage_locals, next_local_mem) =
            collect_fn_locals(func, &param_offsets, locals_in_memory, 0x80, &mut layout);
        let emit_scratch_base = next_local_mem.max(0x80);
        let rec_params = StorageLayout::record_params_of(func);
        let mut env = ValEnv {
            func_name: &func.name,
            param_offsets: &param_offsets,
            mem_locals: &mem_locals,
            storage_locals: &storage_locals,
            rec_params: &rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &fn_singleton_params,
            type_info: &type_info,
            scratch_off: 0,
            in_init: false,
            label_counter: &mut rt_label_counter,
        };

        // Mandatory auth check + zero-address bypass guard
        if let Some(auth) = &func.auth_check {
            match auth {
                MirValue::Bool(true) | MirValue::Caller => {}
                other => {
                    rt.push(Op::Caller);
                    rt.push(Op::IsZero);
                    rt.push(Op::PushLabel("revert_err"));
                    rt.push(Op::JumpI);
                    emit_val_ops(other, &mut env, &mut layout, &mut rt);
                    rt.push(Op::Caller);
                    rt.push(Op::Eq);
                    rt.push(Op::IsZero);
                    rt.push(Op::PushLabel("revert_err"));
                    rt.push(Op::JumpI);
                }
            }
        }

        // Automated keeper timestamp guard (keyed per record ID when interval is a record field)
        if func.automated {
            let last_base_slot = layout.slot_of_field(&func.name, "last_run");
            let emit_last_run_slot = |env: &ValEnv<'_>, ops: &mut Vec<Op>| {
                if let Some(MirValue::Field { base, .. }) = &func.automated_interval {
                    if env.rec_params.contains_key(base) && !env.singleton_params.contains(base) {
                        if let Some(&off) = env.param_offsets.get(base) {
                            ops.push(push_u64(off));
                            ops.push(Op::CalldataLoad);
                        } else {
                            ops.push(Op::Push0);
                        }
                        ops.push(push_u64(last_base_slot));
                        emit_map_slot_ops(env.scratch_off, ops);
                        return;
                    }
                }
                ops.push(push_u64(last_base_slot));
            };
            emit_last_run_slot(&env, &mut rt);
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
            emit_last_run_slot(&env, &mut rt);
            rt.push(Op::SStore);
        }

        let prefix = format!("fn_{idx}_bb");
        emit_fn_blocks(
            mir,
            func,
            &prefix,
            emit_scratch_base,
            use_transient_guard,
            &mut env,
            &mut layout,
            &mut rt,
        );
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

        rt.push(Op::Label("perform_upkeep"));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop);
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard {
            Op::TLoad
        } else {
            Op::SLoad
        });
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        rt.push(Op::Push1(1));
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard {
            Op::TStore
        } else {
            Op::SStore
        });
        rt.push(Op::Push0);
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard {
            Op::TStore
        } else {
            Op::SStore
        });
        rt.push(Op::Stop);
    }

    rt.push(Op::Label("revert_err"));
    rt.push(Op::JumpDest);
    rt.push(Op::Push0);
    rt.push(Op::Push0);
    rt.push(Op::Revert);

    let runtime_bytes = assemble(&rt);

    // 2. Assemble initcode (constructor + copy runtime)
    let mut init_ops: Vec<Op> = vec![
        // Reject non-zero ETH value in constructor (nonpayable)
        Op::CallValue,
        Op::PushLabel("init_revert"),
        Op::JumpI,
        // Record deployer as contract owner in OWNER_SLOT (slot 1)
        Op::Caller,
        push_u64(OWNER_SLOT),
        Op::SStore,
    ];
    let mut init_label_counter = 0usize;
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
        let mut init_offsets = HashMap::new();
        if !abi_init_params.is_empty() {
            let args_bytes = (abi_init_params.len() * 32) as u64;
            // codecopy(0, sub(codesize(), args_bytes), args_bytes)
            init_ops.push(push_u64(args_bytes));
            init_ops.push(push_u64(args_bytes));
            init_ops.push(Op::CodeSize);
            init_ops.push(Op::Sub);
            init_ops.push(Op::Push0);
            init_ops.push(Op::CodeCopy);

            for (i, (pname, pty, _)) in abi_init_params.iter().enumerate() {
                let off = (i * 32) as u64;
                init_offsets.insert(pname.clone(), off);
                emit_param_validation(pname, pty, off, true, "init_revert", &mut init_ops);
            }
        }

        let init_scratch = ((abi_init_params.len() * 32) as u64).max(64);
        let init_mem_start = init_scratch + 64;
        let (init_mem_locals, init_storage_locals, init_next_mem) =
            collect_fn_locals(init, &init_offsets, false, init_mem_start, &mut layout);
        let init_emit_scratch = init_next_mem.max(init_mem_start);
        let init_rec_params = StorageLayout::record_params_of(init);
        let mut init_env = ValEnv {
            func_name: &init.name,
            param_offsets: &init_offsets,
            mem_locals: &init_mem_locals,
            storage_locals: &init_storage_locals,
            rec_params: &init_rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &init_singleton_params,
            type_info: &type_info,
            scratch_off: init_scratch,
            in_init: true,
            label_counter: &mut init_label_counter,
        };

        emit_fn_blocks(
            mir,
            init,
            "init_bb",
            init_emit_scratch,
            use_transient_guard,
            &mut init_env,
            &mut layout,
            &mut init_ops,
        );
    }

    init_ops.push(Op::Label("init_done"));
    init_ops.push(Op::JumpDest);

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

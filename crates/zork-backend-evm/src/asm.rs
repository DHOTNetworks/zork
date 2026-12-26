//! Pure-Rust, zero-dependency EVM bytecode assembler (Shanghai/Cancun-compatible).
//!
//! Emits deployable EVM initcode + runtime bytecode directly from `MirModule`
//! without shelling out to `solc`, while keeping `emit_yul_from_mir` as an
//! auditable Yul IR representation.

use std::collections::{BTreeSet, HashMap, HashSet};

use zork_ir::mir::{MirBinOp, MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};

use crate::abi::{
    abi_encode_dynamic_words, abi_type_name, event_signature, event_topic, function_selector,
    is_dynamic_abi_type, is_singleton_param, keccak256, parse_int_256_be, resolve_external_call,
    ModuleTypeInfo, StorageLayout, OWNER_SLOT, REENTRANCY_GUARD_SLOT,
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
    CalldataCopy,
    CodeSize,
    CodeCopy,
    ReturnDataSize,
    ReturnDataCopy,
    Address,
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
    Gas,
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
    Call,
    DelegateCall,
    StaticCall,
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
            Op::Address => out.push(0x30),
            Op::Caller => out.push(0x33),
            Op::CallValue => out.push(0x34),
            Op::CalldataLoad => out.push(0x35),
            Op::CalldataSize => out.push(0x36),
            Op::CalldataCopy => out.push(0x37),
            Op::CodeSize => out.push(0x38),
            Op::CodeCopy => out.push(0x39),
            Op::ReturnDataSize => out.push(0x3d),
            Op::ReturnDataCopy => out.push(0x3e),
            Op::Timestamp => out.push(0x42),
            Op::Pop => out.push(0x50),
            Op::MLoad => out.push(0x51),
            Op::MStore => out.push(0x52),
            Op::SLoad => out.push(0x54),
            Op::SStore => out.push(0x55),
            Op::Jump => out.push(0x56),
            Op::JumpI => out.push(0x57),
            Op::JumpDest => out.push(0x5b),
            Op::Gas => out.push(0x5a),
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
            Op::Call => out.push(0xf1),
            Op::DelegateCall => out.push(0xf4),
            Op::StaticCall => out.push(0xfa),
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

/// Returns a boolean mask indicating which ops should be skipped because they are
/// unreferenced `Op::JumpDest` markers immediately following unused label(s).
fn unused_jumpdest_mask(ops: &[Op]) -> Vec<bool> {
    let mut referenced: HashSet<&str> = HashSet::new();
    for op in ops {
        match op {
            Op::PushLabel(name) => {
                referenced.insert(name);
            }
            Op::PushLabelDyn(name) => {
                referenced.insert(name.as_str());
            }
            _ => {}
        }
    }

    let mut skip = vec![false; ops.len()];
    let mut i = 0;
    while i < ops.len() {
        if matches!(ops[i], Op::Label(_) | Op::LabelDyn(_)) {
            let mut any_ref = false;
            let mut j = i;
            while j < ops.len() {
                match &ops[j] {
                    Op::Label(name) => {
                        if referenced.contains(name) {
                            any_ref = true;
                        }
                        j += 1;
                    }
                    Op::LabelDyn(name) => {
                        if referenced.contains(name.as_str()) {
                            any_ref = true;
                        }
                        j += 1;
                    }
                    _ => break,
                }
            }
            if !any_ref && j < ops.len() && matches!(ops[j], Op::JumpDest) {
                skip[j] = true;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    skip
}

/// Assembles a slice of `Op`s into raw EVM bytecode using a 2-pass label resolver,
/// failing with an explicit error if any label offset exceeds the 16-bit `PUSH2` limit (65,535 bytes).
pub fn try_assemble(ops: &[Op]) -> Result<Vec<u8>, String> {
    let skip = unused_jumpdest_mask(ops);
    let mut labels = HashMap::new();
    let mut offset = 0usize;
    for (idx, op) in ops.iter().enumerate() {
        if skip[idx] {
            continue;
        }
        match op {
            Op::Label(name) => {
                let off_u16 = u16::try_from(offset).map_err(|_| {
                    format!(
                        "EVM bytecode label '{name}' offset {offset} exceeds 16-bit Push2 limit ({})",
                        u16::MAX
                    )
                })?;
                labels.insert((*name).to_string(), off_u16);
            }
            Op::LabelDyn(name) => {
                let off_u16 = u16::try_from(offset).map_err(|_| {
                    format!(
                        "EVM bytecode label '{name}' offset {offset} exceeds 16-bit Push2 limit ({})",
                        u16::MAX
                    )
                })?;
                labels.insert(name.clone(), off_u16);
            }
            _ => offset += op.byte_len(),
        }
    }
    let mut bytes = Vec::with_capacity(offset);
    for (idx, op) in ops.iter().enumerate() {
        if skip[idx] {
            continue;
        }
        op.encode(&labels, &mut bytes);
    }
    Ok(bytes)
}

/// Assembles a slice of `Op`s into raw EVM bytecode using a 2-pass label resolver.
/// Panics if any label offset exceeds the 16-bit `PUSH2` limit (65,535 bytes).
pub fn assemble(ops: &[Op]) -> Vec<u8> {
    try_assemble(ops).unwrap_or_else(|e| panic!("{e}"))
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
    is_action: bool,
    param_offsets: &'a HashMap<String, u64>,
    mem_locals: &'a HashMap<String, u64>,
    storage_locals: &'a HashMap<String, u64>,
    rec_params: &'a HashMap<String, String>,
    singleton_records: &'a BTreeSet<String>,
    singleton_params: &'a HashSet<String>,
    type_info: &'a ModuleTypeInfo,
    scratch_off: u64,
    in_init: bool,
    init_rt_len: u64,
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
            if signed {
                // Reject INT256_MIN % -1 for parity with safeSDiv and Solana's signed rem overflow check (error 11)
                ops.push(Op::PushBytes(int256_min_bytes()));
                ops.push(Op::Dup2);
                ops.push(Op::Eq);
                ops.push(Op::PushBytes(vec![0xff; 32]));
                ops.push(Op::Dup4);
                ops.push(Op::Eq);
                ops.push(Op::And);
                ops.push(Op::PushLabel(rev));
                ops.push(Op::JumpI);
                ops.push(Op::SMod);
            } else {
                ops.push(Op::Mod);
            }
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
        MirValue::Local(n) if n == "msg_value" && !env.param_offsets.contains_key(n) => {
            ops.push(Op::CallValue);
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

fn count_local_uses_in_val(val: &MirValue, counts: &mut HashMap<String, usize>) {
    match val {
        MirValue::Local(n) => {
            *counts.entry(n.clone()).or_insert(0) += 1;
        }
        MirValue::Field { base, .. } => {
            *counts.entry(base.clone()).or_insert(0) += 1;
        }
        MirValue::Index { base, index } => {
            count_local_uses_in_val(base, counts);
            count_local_uses_in_val(index, counts);
        }
        MirValue::Not(inner) => count_local_uses_in_val(inner, counts),
        MirValue::Binary { lhs, rhs, .. } => {
            count_local_uses_in_val(lhs, counts);
            count_local_uses_in_val(rhs, counts);
        }
        MirValue::Bool(_) | MirValue::Int(_) | MirValue::Str(_) | MirValue::Caller | MirValue::Owner | MirValue::MapLiteral(_) => {}
    }
}

fn count_local_uses_in_fn(func: &MirFunction) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for bb in &func.blocks {
        for stmt in &bb.stmts {
            match stmt {
                MirStmt::Require { cond, .. } => count_local_uses_in_val(cond, &mut counts),
                MirStmt::Assign { target, value } => {
                    if !matches!(target, MirValue::Local(_)) {
                        count_local_uses_in_val(target, &mut counts);
                    }
                    count_local_uses_in_val(value, &mut counts);
                }
                MirStmt::CheckedBinOp { lhs, rhs, .. } => {
                    count_local_uses_in_val(lhs, &mut counts);
                    count_local_uses_in_val(rhs, &mut counts);
                }
                MirStmt::Transfer { amount, from, to } => {
                    count_local_uses_in_val(amount, &mut counts);
                    count_local_uses_in_val(from, &mut counts);
                    count_local_uses_in_val(to, &mut counts);
                }
                MirStmt::Mint { amount, to } => {
                    count_local_uses_in_val(amount, &mut counts);
                    count_local_uses_in_val(to, &mut counts);
                }
                MirStmt::Burn { amount, from } => {
                    count_local_uses_in_val(amount, &mut counts);
                    count_local_uses_in_val(from, &mut counts);
                }
                MirStmt::Destroy { target } => count_local_uses_in_val(target, &mut counts),
                MirStmt::Emit { args, .. } => {
                    for a in args {
                        count_local_uses_in_val(a, &mut counts);
                    }
                }
                MirStmt::ExternalCall { target, args } => {
                    *counts.entry(target.clone()).or_insert(0) += 1;
                    if let Some((base, _)) = target.split_once("::") {
                        *counts.entry(base.to_string()).or_insert(0) += 1;
                    }
                    for a in args {
                        count_local_uses_in_val(a, &mut counts);
                    }
                }
                MirStmt::Create { .. } => {}
            }
        }
        match &bb.terminator {
            MirTerminator::Branch { cond, .. } => count_local_uses_in_val(cond, &mut counts),
            MirTerminator::Return(Some(v)) => count_local_uses_in_val(v, &mut counts),
            _ => {}
        }
    }
    counts
}

fn is_zero_int(v: &MirValue) -> bool {
    matches!(v, MirValue::Int(s) if zork_ir::mir::split_int_suffix(s).0 == "0")
}

fn val_key(v: &MirValue) -> String {
    format!("{v:?}")
}

fn val_is_pure_param_or_const(v: &MirValue, env: &ValEnv<'_>) -> bool {
    match v {
        MirValue::Int(_) | MirValue::Bool(_) | MirValue::Caller | MirValue::Owner => true,
        MirValue::Local(n) => env.param_offsets.contains_key(n),
        _ => false,
    }
}

fn record_proven_fact(
    op: MirBinOp,
    lhs: &MirValue,
    rhs: &MirValue,
    proven_ge: &mut HashSet<(String, String)>,
    proven_nonzero: &mut HashSet<String>,
) {
    match op {
        MirBinOp::GtEq => {
            proven_ge.insert((val_key(lhs), val_key(rhs)));
        }
        MirBinOp::LtEq => {
            proven_ge.insert((val_key(rhs), val_key(lhs)));
        }
        MirBinOp::Gt => {
            proven_ge.insert((val_key(lhs), val_key(rhs)));
            if is_zero_int(rhs) {
                proven_nonzero.insert(val_key(lhs));
            }
        }
        MirBinOp::Lt => {
            proven_ge.insert((val_key(rhs), val_key(lhs)));
            if is_zero_int(lhs) {
                proven_nonzero.insert(val_key(rhs));
            }
        }
        MirBinOp::NotEq => {
            if is_zero_int(rhs) {
                proven_nonzero.insert(val_key(lhs));
            } else if is_zero_int(lhs) {
                proven_nonzero.insert(val_key(rhs));
            }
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
    let local_uses = count_local_uses_in_fn(func);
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
        // Track facts proven by `requires` within this basic block so redundant
        // checked_sub / checked_div guards can be elided safely.
        let mut proven_ge: HashSet<(String, String)> = HashSet::new();
        let mut proven_nonzero: HashSet<String> = HashSet::new();
        let mut stmt_idx = 0usize;
        while stmt_idx < bb.stmts.len() {
            let stmt = &bb.stmts[stmt_idx];
            // Fast path: fuse single-use `CheckedBinOp` directly consumed by `Require`
            // on the EVM stack (eliminates MSTORE(0x80) / MLOAD(0x80) round-trip).
            if let (
                MirStmt::CheckedBinOp {
                    dst,
                    op,
                    lhs,
                    rhs,
                    ty,
                },
                Some(MirStmt::Require {
                    cond: MirValue::Local(req_name),
                    ..
                }),
            ) = (stmt, bb.stmts.get(stmt_idx + 1))
            {
                if dst == req_name
                    && local_uses.get(dst).copied().unwrap_or(0) == 1
                    && !env.param_offsets.contains_key(dst)
                {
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
                    ops.push(Op::IsZero);
                    ops.push(Op::PushLabel(rev));
                    ops.push(Op::JumpI);
                    if !signed
                        && val_is_pure_param_or_const(lhs, env)
                        && val_is_pure_param_or_const(rhs, env)
                    {
                        record_proven_fact(*op, lhs, rhs, &mut proven_ge, &mut proven_nonzero);
                    }
                    stmt_idx += 2;
                    continue;
                }
            }
            stmt_idx += 1;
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
                    let key = val_key(&MirValue::Local(n.clone()));
                    proven_ge.retain(|(a, b)| a != &key && b != &key);
                    proven_nonzero.remove(&key);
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
                    let is_str_target = matches!(target, MirValue::Field { .. })
                        && matches!(
                            env.type_info.infer_val_type(env.func_name, target, env.rec_params),
                            Some(MirType::String | MirType::Bytes)
                        );
                    let is_str_value = matches!(value, MirValue::Str(_))
                        || (matches!(value, MirValue::Local(n) if env.param_offsets.contains_key(n))
                            && matches!(
                                env.type_info.infer_val_type(env.func_name, value, env.rec_params),
                                Some(MirType::String | MirType::Bytes)
                            ));
                    if matches!(target, MirValue::Field { .. }) && (is_str_target || is_str_value) {
                        match value {
                            MirValue::Str(s) => {
                                let bytes = s.as_bytes();
                                let lbl_id = *env.label_counter;
                                *env.label_counter += 1;
                                let lbl_clr_loop = format!("str_lit_clr_loop_{lbl_id}");
                                let lbl_clr_done = format!("str_lit_clr_done_{lbl_id}");
                                let s_slot_mem = emit_scratch_base;
                                let d_slot_mem = emit_scratch_base + 32;
                                let old_w_mem = emit_scratch_base + 64;
                                let idx_mem = emit_scratch_base + 96;

                                // Save target slot and compute old_words if previous value was long
                                emit_target_slot_ops(target, env, layout, ops);
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::MStore);
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SLoad); // old_hdr
                                ops.push(Op::Dup1);
                                ops.push(Op::Push1(1));
                                ops.push(Op::And); // old_hdr & 1
                                ops.push(Op::Push1(1));
                                ops.push(Op::Swap1);
                                // if (old_hdr & 1) == 0 -> old_words = 0, else (old_hdr >> 1) + 31 >> 5
                                let lbl_was_long = format!("str_lit_was_long_{lbl_id}");
                                let lbl_old_ok = format!("str_lit_old_ok_{lbl_id}");
                                ops.push(Op::Pop);
                                ops.push(Op::PushLabelDyn(lbl_was_long.clone()));
                                ops.push(Op::JumpI);
                                ops.push(Op::Pop);
                                ops.push(Op::Push0);
                                ops.push(push_u64(old_w_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_old_ok.clone()));
                                ops.push(Op::Jump);
                                ops.push(Op::LabelDyn(lbl_was_long));
                                ops.push(Op::JumpDest);
                                ops.push(Op::Push1(1));
                                ops.push(Op::Shr);
                                ops.push(Op::Push1(31));
                                ops.push(Op::Add);
                                ops.push(Op::Push1(5));
                                ops.push(Op::Shr);
                                ops.push(push_u64(old_w_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::LabelDyn(lbl_old_ok));
                                ops.push(Op::JumpDest);

                                let new_words = if bytes.len() <= 31 {
                                    let mut word = [0u8; 32];
                                    word[..bytes.len()].copy_from_slice(bytes);
                                    word[31] = (bytes.len() * 2) as u8;
                                    ops.push(push_bytes_trimmed(&word));
                                    ops.push(push_u64(s_slot_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::SStore);
                                    0u64
                                } else {
                                    let (len, words) = abi_encode_dynamic_words(bytes);
                                    // sstore(s_slot, len * 2 + 1)
                                    ops.push(push_u64((len * 2 + 1) as u64));
                                    ops.push(push_u64(s_slot_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::SStore);
                                    // d_slot = keccak256(s_slot_mem, 32)
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(s_slot_mem));
                                    ops.push(Op::Keccak256);
                                    ops.push(push_u64(d_slot_mem));
                                    ops.push(Op::MStore);
                                    for (wi, word) in words.iter().enumerate() {
                                        ops.push(push_bytes_trimmed(word));
                                        ops.push(push_u64(d_slot_mem));
                                        ops.push(Op::MLoad);
                                        if wi > 0 {
                                            ops.push(push_u64(wi as u64));
                                            ops.push(Op::Add);
                                        }
                                        ops.push(Op::SStore);
                                    }
                                    words.len() as u64
                                };

                                // Clear trailing slots [new_words .. old_words) if old_words > new_words
                                ops.push(push_u64(new_words));
                                ops.push(push_u64(old_w_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Gt); // old_words > new_words
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_clr_done.clone()));
                                ops.push(Op::JumpI);
                                if new_words == 0 {
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(s_slot_mem));
                                    ops.push(Op::Keccak256);
                                    ops.push(push_u64(d_slot_mem));
                                    ops.push(Op::MStore);
                                }
                                ops.push(push_u64(new_words));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::LabelDyn(lbl_clr_loop.clone()));
                                ops.push(Op::JumpDest);
                                ops.push(push_u64(old_w_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Lt); // idx < old_words
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_clr_done.clone()));
                                ops.push(Op::JumpI);
                                ops.push(Op::Push0);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(d_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::SStore);
                                ops.push(Op::Push1(1));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_clr_loop));
                                ops.push(Op::Jump);
                                ops.push(Op::LabelDyn(lbl_clr_done));
                                ops.push(Op::JumpDest);
                                continue;
                            }
                            MirValue::Local(pname) if env.param_offsets.contains_key(pname) => {
                                let p_off = env.param_offsets[pname.as_str()];
                                let lbl_id = *env.label_counter;
                                *env.label_counter += 1;
                                let lbl_long = format!("str_store_long_{lbl_id}");
                                let lbl_loop = format!("str_store_loop_{lbl_id}");
                                let lbl_full = format!("str_store_full_{lbl_id}");
                                let lbl_done = format!("str_store_done_{lbl_id}");

                                // Scratch memory slots (all >= emit_scratch_base, disjoint from param heads and locals)
                                let s_slot_mem = emit_scratch_base;
                                let len_mem = emit_scratch_base + 32;
                                let src_mem = emit_scratch_base + 64;
                                let d_slot_mem = emit_scratch_base + 96;
                                let idx_mem = emit_scratch_base + 128;
                                let tmp_mem = emit_scratch_base + 160;

                                // Save target storage slot
                                emit_target_slot_ops(target, env, layout, ops);
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::MStore);

                                if env.in_init {
                                    // Overflow-safe codesize() bounds checks for constructor dynamic args
                                    // args_start = runtime_start + init_rt_len
                                    ops.push(Op::CodeSize);
                                    ops.push(push_u64(env.init_rt_len));
                                    ops.push(Op::PushLabel("runtime_start"));
                                    ops.push(Op::Add); // args_start
                                    ops.push(Op::Dup1);
                                    ops.push(Op::Swap2); // [args_start, codesize, args_start]
                                    ops.push(Op::Gt); // args_start > codesize
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);
                                    // check rel <= codesize() - args_start
                                    ops.push(push_u64(env.init_rt_len));
                                    ops.push(Op::PushLabel("runtime_start"));
                                    ops.push(Op::Add); // args_start
                                    ops.push(Op::CodeSize);
                                    ops.push(Op::Sub); // codesize - args_start
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::MLoad); // rel
                                    ops.push(Op::Gt); // rel > codesize - args_start
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);

                                    // codecopy(tmp_mem, args_start + rel, 32); len = mload(tmp_mem)
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(env.init_rt_len));
                                    ops.push(Op::PushLabel("runtime_start"));
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::CodeCopy);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(len_mem));
                                    ops.push(Op::MStore);

                                    // data_src = args_start + rel + 32
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(env.init_rt_len));
                                    ops.push(Op::PushLabel("runtime_start"));
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MStore);

                                    // check data_src <= codesize() && len <= codesize() - data_src
                                    ops.push(Op::CodeSize);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt); // data_src > codesize
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::CodeSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt); // len > codesize - data_src
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);
                                } else {
                                    // if calldatasize() < 36 || rel > calldatasize() - 36 -> revert
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Gt); // 36 > calldatasize()
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub); // calldatasize() - 36
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad); // rel
                                    ops.push(Op::Gt); // rel > calldatasize() - 36
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);

                                    // len = calldataload(4 + rel)
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad);
                                    ops.push(Op::Push1(4));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataLoad);
                                    ops.push(push_u64(len_mem));
                                    ops.push(Op::MStore);

                                    // data_src = 36 + rel
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MStore);

                                    // if len > calldatasize() - data_src -> revert
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub); // calldatasize() - data_src
                                    ops.push(push_u64(len_mem));
                                    ops.push(Op::MLoad); // len
                                    ops.push(Op::Gt); // len > calldatasize() - data_src
                                    ops.push(Op::PushLabel(rev));
                                    ops.push(Op::JumpI);
                                }

                                // if len >= 32 (i.e. 31 < len) goto lbl_long
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(31));
                                ops.push(Op::Lt);
                                ops.push(Op::PushLabelDyn(lbl_long.clone()));
                                ops.push(Op::JumpI);

                                // Short string (len <= 31):
                                if env.in_init {
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::CodeCopy);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::MLoad);
                                } else {
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::CalldataLoad);
                                }
                                // mask = not(shr(len * 8, not(0)))
                                ops.push(Op::Push0);
                                ops.push(Op::Not);
                                ops.push(Op::Push1(8));
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Mul);
                                ops.push(Op::Shr);
                                ops.push(Op::Not);
                                ops.push(Op::And);
                                // or(masked_word, len * 2)
                                ops.push(Op::Push1(2));
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Mul);
                                ops.push(Op::Or);
                                // sstore(s_slot, word)
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SStore);
                                ops.push(Op::PushLabelDyn(lbl_done.clone()));
                                ops.push(Op::Jump);

                                // Long string (len >= 32):
                                ops.push(Op::LabelDyn(lbl_long));
                                ops.push(Op::JumpDest);
                                // sstore(s_slot, len * 2 + 1)
                                ops.push(Op::Push1(1));
                                ops.push(Op::Push1(2));
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Mul);
                                ops.push(Op::Add);
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SStore);
                                // d_slot = keccak256(s_slot_mem, 32)
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(s_slot_mem));
                                ops.push(Op::Keccak256);
                                ops.push(push_u64(d_slot_mem));
                                ops.push(Op::MStore);
                                // idx = 0
                                ops.push(Op::Push0);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);

                                ops.push(Op::LabelDyn(lbl_loop.clone()));
                                ops.push(Op::JumpDest);
                                // if !(idx < len) goto lbl_done
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Lt);
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_done.clone()));
                                ops.push(Op::JumpI);

                                // load word at src + idx
                                if env.in_init {
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(idx_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::CodeCopy);
                                    ops.push(push_u64(tmp_mem));
                                    ops.push(Op::MLoad);
                                } else {
                                    ops.push(push_u64(idx_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(src_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataLoad);
                                }
                                // if !(idx + 32 > len) goto lbl_full
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::Gt);
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_full.clone()));
                                ops.push(Op::JumpI);
                                // mask trailing bytes: rem = len - idx
                                ops.push(Op::Push0);
                                ops.push(Op::Not);
                                ops.push(Op::Push1(8));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Sub);
                                ops.push(Op::Mul);
                                ops.push(Op::Shr);
                                ops.push(Op::Not);
                                ops.push(Op::And);

                                ops.push(Op::LabelDyn(lbl_full));
                                ops.push(Op::JumpDest);
                                // sstore(d_slot + (idx >> 5), word)
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(5));
                                ops.push(Op::Shr);
                                ops.push(push_u64(d_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::SStore);
                                // idx += 32
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_loop));
                                ops.push(Op::Jump);

                                ops.push(Op::LabelDyn(lbl_done));
                                ops.push(Op::JumpDest);
                                continue;
                            }
                            MirValue::Field { .. } => {
                                let lbl_id = *env.label_counter;
                                *env.label_counter += 1;
                                let lbl_done = format!("str_copy_done_{lbl_id}");
                                let lbl_loop = format!("str_copy_loop_{lbl_id}");
                                let src_slot_mem = emit_scratch_base;
                                let dst_slot_mem = emit_scratch_base + 32;
                                let len_mem = emit_scratch_base + 64;
                                let src_d_mem = emit_scratch_base + 96;
                                let dst_d_mem = emit_scratch_base + 128;
                                let idx_mem = emit_scratch_base + 160;

                                // Save src_slot and dst_slot
                                emit_target_slot_ops(value, env, layout, ops);
                                ops.push(push_u64(src_slot_mem));
                                ops.push(Op::MStore);
                                emit_target_slot_ops(target, env, layout, ops);
                                ops.push(push_u64(dst_slot_mem));
                                ops.push(Op::MStore);

                                // hdr = sload(src_slot); sstore(dst_slot, hdr)
                                ops.push(push_u64(src_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SLoad);
                                ops.push(Op::Dup1);
                                ops.push(push_u64(dst_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SStore);

                                // if (hdr & 1) == 0 goto lbl_done
                                ops.push(Op::Push1(1));
                                ops.push(Op::And);
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_done.clone()));
                                ops.push(Op::JumpI);

                                // len = sload(src_slot) >> 1
                                ops.push(push_u64(src_slot_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::SLoad);
                                ops.push(Op::Push1(1));
                                ops.push(Op::Shr);
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MStore);

                                // src_d = keccak256(src_slot_mem, 32)
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(src_slot_mem));
                                ops.push(Op::Keccak256);
                                ops.push(push_u64(src_d_mem));
                                ops.push(Op::MStore);

                                // dst_d = keccak256(dst_slot_mem, 32)
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(dst_slot_mem));
                                ops.push(Op::Keccak256);
                                ops.push(push_u64(dst_d_mem));
                                ops.push(Op::MStore);

                                // idx = 0
                                ops.push(Op::Push0);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);

                                ops.push(Op::LabelDyn(lbl_loop.clone()));
                                ops.push(Op::JumpDest);
                                // if !(idx < len) goto lbl_done
                                ops.push(push_u64(len_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Lt);
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(lbl_done.clone()));
                                ops.push(Op::JumpI);

                                // sstore(dst_d + (idx >> 5), sload(src_d + (idx >> 5)))
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(5));
                                ops.push(Op::Shr);
                                ops.push(push_u64(src_d_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::SLoad);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(5));
                                ops.push(Op::Shr);
                                ops.push(push_u64(dst_d_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::SStore);

                                // idx += 32
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_loop));
                                ops.push(Op::Jump);

                                ops.push(Op::LabelDyn(lbl_done));
                                ops.push(Op::JumpDest);
                                continue;
                            }
                            _ => {}
                        }
                    }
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
                    let skip_sub_check = !signed
                        && matches!(op, MirBinOp::Sub)
                        && proven_ge.contains(&(val_key(lhs), val_key(rhs)));
                    let skip_div_check = !signed
                        && matches!(op, MirBinOp::Div | MirBinOp::Rem)
                        && proven_nonzero.contains(&val_key(rhs));
                    let dst_key = val_key(&MirValue::Local(dst.clone()));
                    proven_ge.retain(|(a, b)| a != &dst_key && b != &dst_key);
                    proven_nonzero.remove(&dst_key);
                    if skip_sub_check {
                        emit_val_ops(rhs, env, layout, ops);
                        emit_val_ops(lhs, env, layout, ops);
                        ops.push(Op::Sub);
                    } else if skip_div_check {
                        emit_val_ops(rhs, env, layout, ops);
                        emit_val_ops(lhs, env, layout, ops);
                        ops.push(if matches!(op, MirBinOp::Div) {
                            Op::Div
                        } else {
                            Op::Mod
                        });
                    } else {
                        emit_binop_ops(*op, lhs, rhs, signed, env, layout, ops);
                    }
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
                    let mut indexed_args: Vec<(&MirValue, bool)> = Vec::new();
                    let mut data_args: Vec<(&MirValue, bool)> = Vec::new();
                    for (i, arg) in args.iter().enumerate() {
                        let is_dyn = ev_decl
                            .and_then(|e| e.params.get(i))
                            .is_some_and(|(_, t)| is_dynamic_abi_type(t));
                        if ev_decl.is_some_and(|e| e.is_indexed(i)) && indexed_args.len() < 3 {
                            indexed_args.push((arg, is_dyn));
                        } else {
                            data_args.push((arg, is_dyn));
                        }
                    }
                    let has_runtime_dyn = data_args
                        .iter()
                        .any(|(arg, is_dyn)| *is_dyn && !matches!(arg, MirValue::Str(_)));
                    let init_tail = (data_args.len() as u64) * 32;
                    let ev_data_base = if has_runtime_dyn {
                        emit_scratch_base + 128
                    } else {
                        emit_scratch_base
                    };
                    let tail_mem = emit_scratch_base;
                    let tmp_rel_mem = emit_scratch_base + 32;
                    let tmp_len_mem = emit_scratch_base + 64;
                    let tmp_pad_mem = emit_scratch_base + 96;
                    if has_runtime_dyn {
                        ops.push(push_u64(init_tail));
                        ops.push(push_u64(tail_mem));
                        ops.push(Op::MStore);
                    }
                    let mut tail_off = init_tail;
                    for (i, (arg, is_dyn)) in data_args.iter().enumerate() {
                        let head_off = ev_data_base + (i as u64) * 32;
                        if *is_dyn {
                            if !has_runtime_dyn {
                                ops.push(push_u64(tail_off));
                                ops.push(push_u64(head_off));
                                ops.push(Op::MStore);
                                let tail_abs = ev_data_base + tail_off;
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
                                    _ => unreachable!(),
                                }
                            } else if let MirValue::Str(s) = arg {
                                let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                // mstore(head_off, tail)
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(head_off));
                                ops.push(Op::MStore);
                                // mstore(ev_data_base + tail, len)
                                ops.push(push_u64(len as u64));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(ev_data_base));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                for (wi, word) in words.iter().enumerate() {
                                    ops.push(push_bytes_trimmed(word));
                                    ops.push(push_u64(32 + (wi as u64) * 32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(ev_data_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                }
                                ops.push(push_u64(32 + (words.len() as u64) * 32));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MStore);
                            } else if let MirValue::Local(pname) = arg {
                                if env.param_offsets.contains_key(pname.as_str()) && !env.in_init {
                                    let p_off = env.param_offsets[pname.as_str()];
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MStore);
                                    // overflow-safe bounds check
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    // len
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(4));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataLoad);
                                    ops.push(Op::Dup1);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MStore);
                                    // pad = (len + 31) & ~31
                                    ops.push(Op::Push1(31));
                                    ops.push(Op::Add);
                                    ops.push(Op::Push1(31));
                                    ops.push(Op::Not);
                                    ops.push(Op::And);
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MStore);
                                    // check len <= calldatasize() - (36 + rel)
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    // head = tail
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(head_off));
                                    ops.push(Op::MStore);
                                    // write len
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(ev_data_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    // copy bytes
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(ev_data_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataCopy);
                                    // tail += 32 + pad
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MStore);
                                } else {
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(head_off));
                                    ops.push(Op::MStore);
                                    ops.push(push_u64(32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(ev_data_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    emit_val_ops(arg, env, layout, ops);
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(ev_data_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    ops.push(push_u64(64));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MStore);
                                }
                            } else {
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(head_off));
                                ops.push(Op::MStore);
                                ops.push(push_u64(32));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(ev_data_base));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                emit_val_ops(arg, env, layout, ops);
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(ev_data_base));
                                ops.push(Op::Add);
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                ops.push(push_u64(64));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MStore);
                            }
                        } else {
                            emit_val_ops(arg, env, layout, ops);
                            ops.push(push_u64(head_off));
                            ops.push(Op::MStore);
                        }
                    }
                    for (arg, is_dyn) in indexed_args.iter().rev() {
                        if *is_dyn {
                            if let MirValue::Str(s) = arg {
                                let h = keccak256(s.as_bytes());
                                ops.push(push_bytes_trimmed(&h));
                            } else if let MirValue::Local(pname) = arg {
                                if env.param_offsets.contains_key(pname.as_str()) && !env.in_init {
                                    let p_off = env.param_offsets[pname.as_str()];
                                    let scratch = emit_scratch_base + 512;
                                    // rel = calldataload(p_off), bounds-check, copy to scratch, keccak256
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MStore);
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(4));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataLoad);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MStore);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt);
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(push_u64(scratch));
                                    ops.push(Op::CalldataCopy);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(scratch));
                                    ops.push(Op::Keccak256);
                                } else {
                                    emit_val_ops(arg, env, layout, ops);
                                }
                            } else {
                                emit_val_ops(arg, env, layout, ops);
                            }
                        } else {
                            emit_val_ops(arg, env, layout, ops);
                        }
                    }
                    ops.push(push_bytes_trimmed(&topic));
                    if data_args.is_empty() {
                        ops.push(Op::Push0);
                        ops.push(Op::Push0);
                    } else if has_runtime_dyn {
                        ops.push(push_u64(tail_mem));
                        ops.push(Op::MLoad);
                        ops.push(push_u64(ev_data_base));
                    } else {
                        ops.push(push_u64(tail_off));
                        ops.push(push_u64(ev_data_base));
                    }
                    let log_op = match indexed_args.len() {
                        0 => Op::Log1,
                        1 => Op::Log2,
                        2 => Op::Log3,
                        _ => Op::Log4,
                    };
                    ops.push(log_op);
                }
                MirStmt::ExternalCall { target, args } => {
                    let resolved = resolve_external_call(
                        target,
                        args,
                        env.func_name,
                        env.type_info,
                        env.rec_params,
                    );
                    let lbl_id = *env.label_counter;
                    *env.label_counter += 1;
                    let lbl_ok = format!("extcall_ok_{lbl_id}");
                    let base = emit_scratch_base;
                    let callee_mem = base;
                    let tail_mem = base + 32;
                    let tmp_len_mem = base + 64;
                    let tmp_pad_mem = base + 96;
                    let tmp_slot_mem = base + 128;
                    let tmp_d_mem = base + 160;
                    let tmp_idx_mem = base + 192;
                    let tmp_rel_mem = base + 224;
                    let has_runtime_dyn = resolved.call_args.iter().any(|arg| {
                        let is_dyn = env
                            .type_info
                            .infer_val_type(env.func_name, arg, env.rec_params)
                            .is_some_and(|t| is_dynamic_abi_type(&t));
                        is_dyn && !matches!(arg, MirValue::Str(_))
                    });
                    let calldata_base = if has_runtime_dyn { base + 256 } else { base + 32 };
                    let body_base = calldata_base + 4;

                    // Evaluate callee address into callee_mem first (may clobber 0..64 via map lookups)
                    let callee = resolved.callee.as_ref().unwrap_or_else(|| {
                        panic!("EVM backend: external call '{target}' is missing an explicit callee address")
                    });
                    emit_val_ops(callee, env, layout, ops);
                    ops.push(push_u64(callee_mem));
                    ops.push(Op::MStore);

                    // Write 4-byte selector left-aligned at calldata_base
                    ops.push(Op::Push4(resolved.selector));
                    ops.push(Op::Push1(224));
                    ops.push(Op::Shl);
                    ops.push(push_u64(calldata_base));
                    ops.push(Op::MStore);

                    let init_tail = (resolved.call_args.len() as u64) * 32;
                    let mut tail_off = init_tail;
                    if has_runtime_dyn {
                        ops.push(push_u64(init_tail));
                        ops.push(push_u64(tail_mem));
                        ops.push(Op::MStore);
                    }

                    for (i, arg) in resolved.call_args.iter().enumerate() {
                        let head_abs = body_base + (i as u64) * 32;
                        let is_dyn = env
                            .type_info
                            .infer_val_type(env.func_name, arg, env.rec_params)
                            .is_some_and(|t| is_dynamic_abi_type(&t));
                        if is_dyn {
                            if let MirValue::Str(s) = arg {
                                let (len, words) = abi_encode_dynamic_words(s.as_bytes());
                                if has_runtime_dyn {
                                    // mstore(head_abs, tail)
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(head_abs));
                                    ops.push(Op::MStore);
                                    // mstore(body_base + tail, len)
                                    ops.push(push_u64(len as u64));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(body_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    for (wi, word) in words.iter().enumerate() {
                                        ops.push(push_bytes_trimmed(word));
                                        ops.push(push_u64(tail_mem));
                                        ops.push(Op::MLoad);
                                        ops.push(push_u64(body_base + 32 + (wi as u64) * 32));
                                        ops.push(Op::Add);
                                        ops.push(Op::MStore);
                                    }
                                    // tail += 32 + words.len() * 32
                                    ops.push(push_u64(32 + (words.len() as u64) * 32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MStore);
                                } else {
                                    ops.push(push_u64(tail_off));
                                    ops.push(push_u64(head_abs));
                                    ops.push(Op::MStore);
                                    let tail_abs = body_base + tail_off;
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
                            } else if let MirValue::Local(pname) = arg {
                                if env.param_offsets.contains_key(pname.as_str()) && !env.in_init {
                                    let p_off = env.param_offsets[pname.as_str()];
                                    // rel = calldataload(p_off)
                                    ops.push(push_u64(p_off));
                                    ops.push(Op::CalldataLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MStore);
                                    // if calldatasize() < 36 || rel > calldatasize() - 36 -> revert
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Gt); // 36 > calldatasize()
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt); // rel > calldatasize() - 36
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    // len = calldataload(4 + rel)
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(4));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataLoad);
                                    ops.push(Op::Dup1);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MStore);
                                    // pad = (len + 31) & ~31
                                    ops.push(Op::Push1(31));
                                    ops.push(Op::Add);
                                    ops.push(Op::Push1(31));
                                    ops.push(Op::Not);
                                    ops.push(Op::And);
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MStore);
                                    // if len > calldatasize() - (36 + rel) -> revert
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataSize);
                                    ops.push(Op::Sub);
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Gt); // len > calldatasize() - (36 + rel)
                                    ops.push(Op::PushLabel("revert_err"));
                                    ops.push(Op::JumpI);
                                    // mstore(head_abs, tail)
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(head_abs));
                                    ops.push(Op::MStore);
                                    // mstore(body_base + tail, len)
                                    ops.push(push_u64(tmp_len_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(body_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    // calldatacopy(body_base + tail + 32, 36 + rel, pad)
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(tmp_rel_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(36));
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(body_base + 32));
                                    ops.push(Op::Add);
                                    ops.push(Op::CalldataCopy);
                                    // tail += 32 + pad
                                    ops.push(push_u64(tmp_pad_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Push1(32));
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MStore);
                                } else {
                                    // Fallback for init / non-param dynamic local
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(head_abs));
                                    ops.push(Op::MStore);
                                    ops.push(Op::Push1(32));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(body_base));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    emit_val_ops(arg, env, layout, ops);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(push_u64(body_base + 32));
                                    ops.push(Op::Add);
                                    ops.push(Op::MStore);
                                    ops.push(Op::Push1(64));
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MLoad);
                                    ops.push(Op::Add);
                                    ops.push(push_u64(tail_mem));
                                    ops.push(Op::MStore);
                                }
                            } else if matches!(arg, MirValue::Field { .. }) {
                                let flbl_id = *env.label_counter;
                                *env.label_counter += 1;
                                let lbl_long = format!("extcall_flong_{flbl_id}");
                                let lbl_loop = format!("extcall_floop_{flbl_id}");
                                let lbl_done = format!("extcall_fdone_{flbl_id}");
                                // mstore(head_abs, tail)
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(head_abs));
                                ops.push(Op::MStore);
                                // fs = slot; fh = sload(fs)
                                emit_target_slot_ops(arg, env, layout, ops);
                                ops.push(Op::Dup1);
                                ops.push(push_u64(tmp_slot_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::SLoad);
                                ops.push(Op::Dup1);
                                ops.push(push_u64(tmp_rel_mem)); // reuse for hdr
                                ops.push(Op::MStore);
                                // if (fh & 1) != 0 goto lbl_long
                                ops.push(Op::Push1(1));
                                ops.push(Op::And);
                                ops.push(Op::PushLabelDyn(lbl_long.clone()));
                                ops.push(Op::JumpI);
                                // Short string: len = (fh & 0xff) >> 1; data = fh & ~0xff
                                ops.push(Op::Push1(0xff));
                                ops.push(push_u64(tmp_rel_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::And);
                                ops.push(Op::Push1(1));
                                ops.push(Op::Shr);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                ops.push(Op::Push1(0xff));
                                ops.push(Op::Not);
                                ops.push(push_u64(tmp_rel_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::And);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base + 32));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                ops.push(Op::Push1(64));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_done.clone()));
                                ops.push(Op::Jump);
                                // Long string:
                                ops.push(Op::LabelDyn(lbl_long));
                                ops.push(Op::JumpDest);
                                ops.push(push_u64(tmp_rel_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(1));
                                ops.push(Op::Shr);
                                ops.push(Op::Dup1);
                                ops.push(push_u64(tmp_len_mem));
                                ops.push(Op::MStore);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                // fd = keccak256(tmp_slot_mem, 32)
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(tmp_slot_mem));
                                ops.push(Op::Keccak256);
                                ops.push(push_u64(tmp_d_mem));
                                ops.push(Op::MStore);
                                // idx = 0
                                ops.push(Op::Push0);
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::LabelDyn(lbl_loop.clone()));
                                ops.push(Op::JumpDest);
                                ops.push(push_u64(tmp_len_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Lt);
                                ops.push(Op::IsZero);
                                ops.push(Op::PushLabelDyn(format!("{lbl_done}_tail")));
                                ops.push(Op::JumpI);
                                // mstore(body_base + tail + 32 + idx, sload(fd + (idx >> 5)))
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(5));
                                ops.push(Op::Shr);
                                ops.push(push_u64(tmp_d_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(Op::SLoad);
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base + 32));
                                ops.push(Op::Add);
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                // idx += 32
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tmp_idx_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::PushLabelDyn(lbl_loop));
                                ops.push(Op::Jump);
                                ops.push(Op::LabelDyn(format!("{lbl_done}_tail")));
                                ops.push(Op::JumpDest);
                                // tail += 32 + ((len + 31) & ~31)
                                ops.push(push_u64(tmp_len_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Push1(31));
                                ops.push(Op::Add);
                                ops.push(Op::Push1(31));
                                ops.push(Op::Not);
                                ops.push(Op::And);
                                ops.push(Op::Push1(32));
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MStore);
                                ops.push(Op::LabelDyn(lbl_done));
                                ops.push(Op::JumpDest);
                            } else {
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(head_abs));
                                ops.push(Op::MStore);
                                ops.push(Op::Push1(32));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                emit_val_ops(arg, env, layout, ops);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(push_u64(body_base + 32));
                                ops.push(Op::Add);
                                ops.push(Op::MStore);
                                ops.push(Op::Push1(64));
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MLoad);
                                ops.push(Op::Add);
                                ops.push(push_u64(tail_mem));
                                ops.push(Op::MStore);
                            }
                        } else {
                            emit_val_ops(arg, env, layout, ops);
                            ops.push(push_u64(head_abs));
                            ops.push(Op::MStore);
                        }
                    }

                    // Push CALL / STATICCALL arguments
                    ops.push(Op::Push0); // retSize
                    ops.push(Op::Push0); // retOffset
                    if has_runtime_dyn {
                        ops.push(push_u64(tail_mem));
                        ops.push(Op::MLoad);
                        ops.push(Op::Push1(4));
                        ops.push(Op::Add); // argsSize = 4 + tail
                    } else {
                        ops.push(push_u64(4 + tail_off)); // argsSize
                    }
                    ops.push(push_u64(calldata_base)); // argsOffset
                    if env.is_action || env.in_init {
                        ops.push(Op::Push0); // value = 0
                        ops.push(push_u64(callee_mem));
                        ops.push(Op::MLoad); // address
                        ops.push(Op::Gas); // gas
                        ops.push(Op::Call);
                    } else {
                        ops.push(push_u64(callee_mem));
                        ops.push(Op::MLoad); // address
                        ops.push(Op::Gas); // gas
                        ops.push(Op::StaticCall);
                    }
                    // if ok != 0 goto lbl_ok; else bubble up revert data
                    ops.push(Op::PushLabelDyn(lbl_ok.clone()));
                    ops.push(Op::JumpI);
                    ops.push(Op::ReturnDataSize);
                    ops.push(Op::Push0);
                    ops.push(Op::Push0);
                    ops.push(Op::ReturnDataCopy);
                    ops.push(Op::ReturnDataSize);
                    ops.push(Op::Push0);
                    ops.push(Op::Revert);
                    ops.push(Op::LabelDyn(lbl_ok));
                    ops.push(Op::JumpDest);
                }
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
                        if let Some(MirValue::Str(s)) = val_opt {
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
                            let total_len = 64 + (words.len() as u64) * 32;
                            emit_guard_exit(ops);
                            ops.push(push_u64(total_len));
                            ops.push(Op::Push0);
                            ops.push(Op::Return);
                        } else if matches!(val_opt, Some(MirValue::Field { .. }))
                            && val_opt.as_ref().is_some_and(|v| {
                                matches!(
                                    env.type_info.infer_val_type(env.func_name, v, env.rec_params),
                                    Some(MirType::String | MirType::Bytes)
                                )
                            })
                        {
                            let lbl_id = *env.label_counter;
                            *env.label_counter += 1;
                            let lbl_long = format!("str_ret_long_{lbl_id}");
                            let lbl_loop = format!("str_ret_loop_{lbl_id}");
                            let lbl_end = format!("str_ret_end_{lbl_id}");
                            let s_slot_mem = emit_scratch_base;
                            let hdr_mem = emit_scratch_base + 32;
                            let len_mem = emit_scratch_base + 64;
                            let d_slot_mem = emit_scratch_base + 96;
                            let idx_mem = emit_scratch_base + 128;

                            emit_target_slot_ops(val_opt.as_ref().unwrap(), env, layout, ops);
                            ops.push(Op::Dup1);
                            ops.push(push_u64(s_slot_mem));
                            ops.push(Op::MStore);
                            ops.push(Op::SLoad);
                            ops.push(push_u64(hdr_mem));
                            ops.push(Op::MStore);

                            // mstore(0, 0x20)
                            ops.push(push_u64(0x20));
                            ops.push(Op::Push0);
                            ops.push(Op::MStore);

                            // if (hdr & 1) != 0 goto lbl_long
                            ops.push(Op::Push1(1));
                            ops.push(push_u64(hdr_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::And);
                            ops.push(Op::PushLabelDyn(lbl_long.clone()));
                            ops.push(Op::JumpI);

                            // Short string:
                            // len = (hdr & 0xff) >> 1
                            ops.push(Op::Push1(0xff));
                            ops.push(push_u64(hdr_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::And);
                            ops.push(Op::Push1(1));
                            ops.push(Op::Shr);
                            ops.push(push_u64(32));
                            ops.push(Op::MStore);
                            // data = hdr & ~0xff
                            ops.push(Op::Push1(0xff));
                            ops.push(Op::Not);
                            ops.push(push_u64(hdr_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::And);
                            ops.push(push_u64(64));
                            ops.push(Op::MStore);
                            emit_guard_exit(ops);
                            ops.push(push_u64(96));
                            ops.push(Op::Push0);
                            ops.push(Op::Return);

                            // Long string:
                            ops.push(Op::LabelDyn(lbl_long));
                            ops.push(Op::JumpDest);
                            // len = hdr >> 1
                            ops.push(push_u64(hdr_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Push1(1));
                            ops.push(Op::Shr);
                            ops.push(Op::Dup1);
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MStore);
                            ops.push(push_u64(32));
                            ops.push(Op::MStore);
                            // d_slot = keccak256(s_slot_mem, 32)
                            ops.push(Op::Push1(32));
                            ops.push(push_u64(s_slot_mem));
                            ops.push(Op::Keccak256);
                            ops.push(push_u64(d_slot_mem));
                            ops.push(Op::MStore);
                            // idx = 0
                            ops.push(Op::Push0);
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MStore);

                            ops.push(Op::LabelDyn(lbl_loop.clone()));
                            ops.push(Op::JumpDest);
                            // if !(idx < len) goto lbl_end
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MLoad);
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Lt);
                            ops.push(Op::IsZero);
                            ops.push(Op::PushLabelDyn(lbl_end.clone()));
                            ops.push(Op::JumpI);

                            // mstore(64 + idx, sload(d_slot + (idx >> 5)))
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Push1(5));
                            ops.push(Op::Shr);
                            ops.push(push_u64(d_slot_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Add);
                            ops.push(Op::SLoad);
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MLoad);
                            ops.push(push_u64(64));
                            ops.push(Op::Add);
                            ops.push(Op::MStore);

                            // idx += 32
                            ops.push(Op::Push1(32));
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Add);
                            ops.push(push_u64(idx_mem));
                            ops.push(Op::MStore);
                            ops.push(Op::PushLabelDyn(lbl_loop));
                            ops.push(Op::Jump);

                            ops.push(Op::LabelDyn(lbl_end));
                            ops.push(Op::JumpDest);
                            emit_guard_exit(ops);
                            // return(0, 64 + ((len + 31) & ~31))
                            ops.push(Op::Push1(31));
                            ops.push(Op::Not);
                            ops.push(Op::Push1(31));
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Add);
                            ops.push(Op::And);
                            ops.push(push_u64(64));
                            ops.push(Op::Add);
                            ops.push(Op::Push0);
                            ops.push(Op::Return);
                        } else if let Some(MirValue::Local(pname)) = val_opt.as_ref().filter(|v| {
                            matches!(v, MirValue::Local(n) if env.param_offsets.contains_key(n))
                                && matches!(
                                    env.type_info.infer_val_type(env.func_name, v, env.rec_params),
                                    Some(MirType::String | MirType::Bytes)
                                )
                        }) {
                            let p_off = env.param_offsets[pname.as_str()];
                            let len_mem = emit_scratch_base;
                            let padded_mem = emit_scratch_base + 32;
                            // Overflow-safe bounds check: calldatasize() >= 36 && rel <= calldatasize() - 36
                            ops.push(Op::CalldataSize);
                            ops.push(Op::Push1(36));
                            ops.push(Op::Gt);
                            ops.push(Op::PushLabel("revert_err"));
                            ops.push(Op::JumpI);
                            ops.push(Op::Push1(36));
                            ops.push(Op::CalldataSize);
                            ops.push(Op::Sub);
                            ops.push(push_u64(p_off));
                            ops.push(Op::CalldataLoad);
                            ops.push(Op::Gt);
                            ops.push(Op::PushLabel("revert_err"));
                            ops.push(Op::JumpI);
                            // rel = calldataload(p_off)
                            // len = calldataload(4 + rel)
                            ops.push(push_u64(p_off));
                            ops.push(Op::CalldataLoad);
                            ops.push(Op::Push1(4));
                            ops.push(Op::Add);
                            ops.push(Op::CalldataLoad);
                            ops.push(Op::Dup1);
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MStore);
                            // check len <= calldatasize() - (36 + rel)
                            ops.push(push_u64(p_off));
                            ops.push(Op::CalldataLoad);
                            ops.push(Op::Push1(36));
                            ops.push(Op::Add);
                            ops.push(Op::CalldataSize);
                            ops.push(Op::Sub);
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Gt);
                            ops.push(Op::PushLabel("revert_err"));
                            ops.push(Op::JumpI);
                            // padded = (len + 31) & ~31
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MLoad);
                            ops.push(Op::Push1(31));
                            ops.push(Op::Add);
                            ops.push(Op::Push1(31));
                            ops.push(Op::Not);
                            ops.push(Op::And);
                            ops.push(Op::Dup1);
                            ops.push(push_u64(padded_mem));
                            ops.push(Op::MStore);
                            // calldatacopy(64, 36 + rel, padded)
                            ops.push(push_u64(p_off));
                            ops.push(Op::CalldataLoad);
                            ops.push(Op::Push1(36));
                            ops.push(Op::Add);
                            ops.push(push_u64(64));
                            ops.push(Op::CalldataCopy);
                            // mstore(0, 0x20); mstore(32, len)
                            ops.push(push_u64(0x20));
                            ops.push(Op::Push0);
                            ops.push(Op::MStore);
                            ops.push(push_u64(len_mem));
                            ops.push(Op::MLoad);
                            ops.push(push_u64(32));
                            ops.push(Op::MStore);
                            emit_guard_exit(ops);
                            ops.push(push_u64(padded_mem));
                            ops.push(Op::MLoad);
                            ops.push(push_u64(64));
                            ops.push(Op::Add);
                            ops.push(Op::Push0);
                            ops.push(Op::Return);
                        } else {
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
                            emit_guard_exit(ops);
                            ops.push(push_u64(96));
                            ops.push(Op::Push0);
                            ops.push(Op::Return);
                        }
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

    /// Parses an EVM hardfork name strictly. Returns `None` for unknown versions
    /// instead of silently defaulting to a fork with EIP-1153 `TLOAD`/`TSTORE`.
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "shanghai" => Some(EvmVersion::Shanghai),
            "cancun" => Some(EvmVersion::Cancun),
            "osaka" => Some(EvmVersion::Osaka),
            _ => None,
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

        // Non-payable by default: reject non-zero ETH value unless `payable action`
        if !func.is_payable {
            rt.push(Op::CallValue);
            rt.push(Op::PushLabel("revert_err"));
            rt.push(Op::JumpI);
        }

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

        let locals_in_memory = true;
        let (mem_locals, storage_locals, next_local_mem) =
            collect_fn_locals(func, &param_offsets, locals_in_memory, 0x80, &mut layout);
        let emit_scratch_base = next_local_mem.max(0x80);
        let rec_params = StorageLayout::record_params_of(func);
        let mut env = ValEnv {
            func_name: &func.name,
            is_action: func.is_action,
            param_offsets: &param_offsets,
            mem_locals: &mem_locals,
            storage_locals: &storage_locals,
            rec_params: &rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &fn_singleton_params,
            type_info: &type_info,
            scratch_off: 0,
            in_init: false,
            init_rt_len: 0,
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
        let automated_fns: Vec<(u32, Option<u64>)> = mir
            .functions
            .iter()
            .filter(|f| f.automated)
            .map(|f| {
                let param_tys: Vec<String> = f
                    .params
                    .iter()
                    .filter(|(_, t, _)| !is_singleton_param(mir, t))
                    .map(|(_, t, _)| abi_type_name(t))
                    .collect();
                let sig = format!("{}({})", f.name, param_tys.join(","));
                let sel = function_selector(&sig);
                let rec_params: HashMap<&str, &str> = f
                    .params
                    .iter()
                    .filter_map(|(n, t, _)| {
                        if let MirType::Record(r) = t {
                            Some((n.as_str(), r.as_str()))
                        } else {
                            None
                        }
                    })
                    .collect();
                let is_per_record = matches!(
                    &f.automated_interval,
                    Some(MirValue::Field { base, .. })
                        if rec_params.contains_key(base.as_str())
                            && !f
                                .params
                                .iter()
                                .any(|(n, t, _)| n == base && is_singleton_param(mir, t))
                );
                let global_slot = if !is_per_record {
                    Some(layout.slot_of_field(&f.name, "last_run"))
                } else {
                    None
                };
                (sel, global_slot)
            })
            .collect();

        // Chainlink-compatible checkUpkeep(bytes checkData) -> (bool upkeepNeeded, bytes performData)
        // When upkeep is ready and non-empty checkData is supplied, forwards checkData immediately
        // after the 4-byte automated selector in performData.
        rt.push(Op::Label("check_upkeep"));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop);
        // Scratch slots: 0x00 = _cd_ptr, 0x20 = _cd_len, 0x40 = _cd_off
        rt.push(Op::Push0);
        rt.push(Op::Push0);
        rt.push(Op::MStore);
        rt.push(Op::Push0);
        rt.push(Op::Push1(0x20));
        rt.push(Op::MStore);
        // if calldatasize() >= 68, parse & bounds-check checkData
        rt.push(Op::CalldataSize);
        rt.push(Op::Push1(68));
        rt.push(Op::Gt); // 68 > calldatasize()
        rt.push(Op::PushLabel("check_upkeep_no_cd"));
        rt.push(Op::JumpI);
        // rel = calldataload(4); if rel > calldatasize() - 36 -> revert
        rt.push(Op::Push1(36));
        rt.push(Op::CalldataSize);
        rt.push(Op::Sub);
        rt.push(Op::Push1(4));
        rt.push(Op::CalldataLoad);
        rt.push(Op::Gt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // off = 4 + rel; store at 0x40
        rt.push(Op::Push1(4));
        rt.push(Op::Push1(4));
        rt.push(Op::CalldataLoad);
        rt.push(Op::Add);
        rt.push(Op::Push1(0x40));
        rt.push(Op::MStore);
        // len = calldataload(off); store at 0x20
        rt.push(Op::Push1(0x40));
        rt.push(Op::MLoad);
        rt.push(Op::CalldataLoad);
        rt.push(Op::Push1(0x20));
        rt.push(Op::MStore);
        // ptr = off + 32; store at 0x00
        rt.push(Op::Push1(32));
        rt.push(Op::Push1(0x40));
        rt.push(Op::MLoad);
        rt.push(Op::Add);
        rt.push(Op::Push0);
        rt.push(Op::MStore);
        // if len > calldatasize() - ptr -> revert
        rt.push(Op::Push0);
        rt.push(Op::MLoad);
        rt.push(Op::CalldataSize);
        rt.push(Op::Sub);
        rt.push(Op::Push1(0x20));
        rt.push(Op::MLoad);
        rt.push(Op::Gt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        rt.push(Op::Label("check_upkeep_no_cd"));
        rt.push(Op::JumpDest);
        for (ai, (_sel, global_slot)) in automated_fns.iter().enumerate() {
            if let Some(slot) = global_slot {
                rt.push(push_u64(*slot));
                rt.push(Op::SLoad);
                rt.push(Op::Timestamp);
                rt.push(Op::Lt);
                rt.push(Op::IsZero);
                rt.push(Op::PushLabelDyn(format!("check_upkeep_ready_{ai}")));
                rt.push(Op::JumpI);
            }
        }
        // Not ready: return (false, "")
        rt.push(Op::Push0);
        rt.push(Op::Push0);
        rt.push(Op::MStore);
        rt.push(Op::Push1(0x40));
        rt.push(Op::Push1(0x20));
        rt.push(Op::MStore);
        rt.push(Op::Push0);
        rt.push(Op::Push1(0x40));
        rt.push(Op::MStore);
        rt.push(Op::Push0);
        rt.push(Op::Push1(0x60));
        rt.push(Op::MStore);
        rt.push(Op::Push1(0x80));
        rt.push(Op::Push0);
        rt.push(Op::Return);
        for (ai, (sel, global_slot)) in automated_fns.iter().enumerate() {
            if global_slot.is_some() {
                rt.push(Op::LabelDyn(format!("check_upkeep_ready_{ai}")));
                rt.push(Op::JumpDest);
                // Save _cd_ptr (0x00) and _cd_len (0x20) to scratch 0x80/0xa0 before writing ABI head
                rt.push(Op::Push0);
                rt.push(Op::MLoad);
                rt.push(Op::Push1(0x80));
                rt.push(Op::MStore);
                rt.push(Op::Push1(0x20));
                rt.push(Op::MLoad);
                rt.push(Op::Push1(0xa0));
                rt.push(Op::MStore);
                // Write ABI head: (true, 0x40, 4 + _cd_len, sel << 224)
                rt.push(Op::Push1(1));
                rt.push(Op::Push0);
                rt.push(Op::MStore);
                rt.push(Op::Push1(0x40));
                rt.push(Op::Push1(0x20));
                rt.push(Op::MStore);
                rt.push(Op::Push1(4));
                rt.push(Op::Push1(0xa0));
                rt.push(Op::MLoad);
                rt.push(Op::Add); // pdata_len = 4 + _cd_len
                rt.push(Op::Dup1);
                rt.push(Op::Push1(0x40));
                rt.push(Op::MStore);
                rt.push(Op::Push4(*sel));
                rt.push(Op::Push1(224));
                rt.push(Op::Shl);
                rt.push(Op::Push1(0x60));
                rt.push(Op::MStore);
                // Wait: copy checkData to 0x64 first if _cd_len > 0 (note 0x80/0xa0 will be overwritten by copy if _cd_len > 28)
                // So load _cd_len and _cd_ptr onto stack BEFORE calldatacopy!
                // Stack currently has [pdata_len]
                rt.push(Op::Push1(0xa0));
                rt.push(Op::MLoad); // [_cd_len, pdata_len]
                rt.push(Op::IsZero);
                rt.push(Op::PushLabelDyn(format!("check_upkeep_ret4_{ai}")));
                rt.push(Op::JumpI);
                // [_cd_len > 0]: compute ret_size = 0x60 + ((pdata_len + 31) & ~31)
                rt.push(Op::Push1(31));
                rt.push(Op::Add);
                rt.push(Op::Push1(31));
                rt.push(Op::Not);
                rt.push(Op::And);
                rt.push(Op::Push1(0x60));
                rt.push(Op::Add); // [ret_size]
                // calldatacopy(0x64, _cd_ptr, _cd_len)
                rt.push(Op::Push1(0xa0));
                rt.push(Op::MLoad); // size = _cd_len
                rt.push(Op::Push1(0x80));
                rt.push(Op::MLoad); // offset = _cd_ptr
                rt.push(Op::Push1(0x64)); // destOffset
                rt.push(Op::CalldataCopy);
                // return(0x00, ret_size)
                rt.push(Op::Push0);
                rt.push(Op::Return);
                rt.push(Op::LabelDyn(format!("check_upkeep_ret4_{ai}")));
                rt.push(Op::JumpDest);
                rt.push(Op::Pop); // pop pdata_len
                rt.push(Op::Push1(0x80));
                rt.push(Op::Push0);
                rt.push(Op::Return);
            }
        }

        // Chainlink-compatible performUpkeep(bytes performData):
        // Validates callvalue == 0, bounds-checks ABI bytes payload (overflow-free),
        // verifies selector is an allowlisted automated action, and self-delegatecalls.
        rt.push(Op::Label("perform_upkeep"));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop);
        // Reject non-zero msg.value
        rt.push(Op::CallValue);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // Require calldatasize() >= 68
        rt.push(Op::Push1(68));
        rt.push(Op::CalldataSize);
        rt.push(Op::Lt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // rel := calldataload(4)
        rt.push(Op::Push1(4));
        rt.push(Op::CalldataLoad);
        // if rel > calldatasize() - 36 { revert }
        rt.push(Op::Push1(36));
        rt.push(Op::CalldataSize);
        rt.push(Op::Sub);
        rt.push(Op::Dup2);
        rt.push(Op::Gt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // off := rel + 4
        rt.push(Op::Push1(4));
        rt.push(Op::Add);
        // len := calldataload(off)
        rt.push(Op::Dup1);
        rt.push(Op::CalldataLoad);
        // if len < 4 { revert }
        rt.push(Op::Dup1);
        rt.push(Op::Push1(4));
        rt.push(Op::Swap1);
        rt.push(Op::Lt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // ptr := off + 32  (stack: [len, ptr])
        rt.push(Op::Swap1);
        rt.push(Op::Push1(32));
        rt.push(Op::Add);
        // if len > calldatasize() - ptr { revert }
        rt.push(Op::Dup1);
        rt.push(Op::CalldataSize);
        rt.push(Op::Sub);
        rt.push(Op::Dup3);
        rt.push(Op::Gt);
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        // target_sel := shr(224, calldataload(ptr))  (stack: [len, ptr, target_sel])
        rt.push(Op::Dup1);
        rt.push(Op::CalldataLoad);
        rt.push(Op::Push1(224));
        rt.push(Op::Shr);
        // Allowlist check against automated action selectors
        for (sel, _) in &automated_fns {
            rt.push(Op::Dup1);
            rt.push(Op::Push4(*sel));
            rt.push(Op::Eq);
            rt.push(Op::PushLabel("perform_upkeep_ok"));
            rt.push(Op::JumpI);
        }
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::Jump);
        rt.push(Op::Label("perform_upkeep_ok"));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop); // pop target_sel -> [len, ptr]
        // calldatacopy(0x80, ptr, len)
        rt.push(Op::Dup2);
        rt.push(Op::Dup2);
        rt.push(Op::Push1(0x80));
        rt.push(Op::CalldataCopy);
        rt.push(Op::Pop); // pop ptr -> [len]
        // delegatecall(gas(), address(), 0x80, len, 0, 0)
        rt.push(Op::Push0);
        rt.push(Op::Push0);
        rt.push(Op::Dup3);
        rt.push(Op::Push1(0x80));
        rt.push(Op::Address);
        rt.push(Op::Gas);
        rt.push(Op::DelegateCall);
        // returndatacopy(0x80, 0, returndatasize())
        rt.push(Op::ReturnDataSize);
        rt.push(Op::Push0);
        rt.push(Op::Push1(0x80));
        rt.push(Op::ReturnDataCopy);
        rt.push(Op::PushLabel("perform_upkeep_ret"));
        rt.push(Op::JumpI);
        rt.push(Op::ReturnDataSize);
        rt.push(Op::Push1(0x80));
        rt.push(Op::Revert);
        rt.push(Op::Label("perform_upkeep_ret"));
        rt.push(Op::JumpDest);
        rt.push(Op::ReturnDataSize);
        rt.push(Op::Push1(0x80));
        rt.push(Op::Return);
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
            let has_dyn_init_params = abi_init_params.iter().any(|(_, t, _)| is_dynamic_abi_type(t));
            if has_dyn_init_params {
                // codecopy(0, add(runtime_start, rt_len), args_bytes)
                init_ops.push(push_u64(args_bytes));
                init_ops.push(push_u64(runtime_bytes.len() as u64));
                init_ops.push(Op::PushLabel("runtime_start"));
                init_ops.push(Op::Add);
                init_ops.push(Op::Push0);
                init_ops.push(Op::CodeCopy);
            } else {
                // codecopy(0, sub(codesize(), args_bytes), args_bytes)
                init_ops.push(push_u64(args_bytes));
                init_ops.push(push_u64(args_bytes));
                init_ops.push(Op::CodeSize);
                init_ops.push(Op::Sub);
                init_ops.push(Op::Push0);
                init_ops.push(Op::CodeCopy);
            }

            for (i, (pname, pty, _)) in abi_init_params.iter().enumerate() {
                let off = (i * 32) as u64;
                init_offsets.insert(pname.clone(), off);
                emit_param_validation(pname, pty, off, true, "init_revert", &mut init_ops);
            }
        }

        let init_scratch = ((abi_init_params.len() * 32) as u64).max(64);
        let init_mem_start = init_scratch + 64;
        let (init_mem_locals, init_storage_locals, init_next_mem) =
            collect_fn_locals(init, &init_offsets, true, init_mem_start, &mut layout);
        let init_emit_scratch = init_next_mem.max(init_mem_start);
        let init_rec_params = StorageLayout::record_params_of(init);
        let mut init_env = ValEnv {
            func_name: &init.name,
            is_action: true,
            param_offsets: &init_offsets,
            mem_locals: &init_mem_locals,
            storage_locals: &init_storage_locals,
            rec_params: &init_rec_params,
            singleton_records: &mir.singleton_records,
            singleton_params: &init_singleton_params,
            type_info: &type_info,
            scratch_off: init_scratch,
            in_init: true,
            init_rt_len: runtime_bytes.len() as u64,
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

    // Reserve fixed placeholder for initcode length using Push2 (checked against u16::MAX)
    let rt_len = u16::try_from(runtime_bytes.len()).unwrap_or_else(|_| {
        panic!(
            "EVM runtime bytecode size {} exceeds 16-bit Push2 limit ({})",
            runtime_bytes.len(),
            u16::MAX
        )
    });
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

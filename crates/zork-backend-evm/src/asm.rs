//! Pure-Rust, zero-dependency EVM bytecode assembler (Shanghai/Cancun-compatible).
//!
//! Emits deployable EVM initcode + runtime bytecode directly from `MirModule`
//! without shelling out to `solc`, while keeping `emit_yul_from_mir` as an
//! auditable Yul IR representation.

use std::collections::HashMap;

use zork_ir::mir::{MirBinOp, MirModule, MirStmt, MirTerminator, MirType, MirValue};

use crate::abi::{abi_type_name, function_selector, StorageLayout, REENTRANCY_GUARD_SLOT};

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

fn push_decimal(s: &str) -> Op {
    if let Ok(v) = s.parse::<u64>() {
        push_u64(v)
    } else {
        Op::Push0
    }
}

/// Emits a value expression onto the top of the EVM stack.
fn emit_val_ops(
    val: &MirValue,
    param_offsets: &HashMap<String, u64>,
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
            if let Some(&off) = param_offsets.get(n) {
                ops.push(push_u64(off));
                ops.push(Op::CalldataLoad);
            } else {
                let slot = layout.slot_of(n);
                ops.push(push_u64(slot));
                ops.push(Op::SLoad);
            }
        }
        MirValue::Field { base, field } => {
            let slot = layout.slot_of_field(base, field);
            ops.push(push_u64(slot));
            ops.push(Op::SLoad);
        }
        MirValue::Index { base, index } => {
            let base_slot = match base.as_ref() {
                MirValue::Field { base: b, field: f } => layout.slot_of_field(b, f),
                MirValue::Local(n) => layout.slot_of(n),
                _ => 1,
            };
            emit_val_ops(index, param_offsets, layout, ops);
            ops.push(push_u64(base_slot));
            ops.push(Op::Add);
            ops.push(Op::SLoad);
        }
        MirValue::Str(_) => ops.push(Op::Push0),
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
    for (idx, func) in mir.functions.iter().enumerate() {
        rt.push(Op::LabelDyn(format!("fn_{idx}")));
        rt.push(Op::JumpDest);
        rt.push(Op::Pop); // pop selector

        // Reentrancy guard enter (slot 0 — SLOAD/SSTORE by default, TLOAD/TSTORE for Cancun EIP-1153)
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard { Op::TLoad } else { Op::SLoad });
        rt.push(Op::PushLabel("revert_err"));
        rt.push(Op::JumpI);
        rt.push(Op::Push1(1));
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard { Op::TStore } else { Op::SStore });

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
                    emit_val_ops(other, &param_offsets, &mut layout, &mut rt);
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
            rt.push(Op::Timestamp);
            rt.push(push_u64(last_slot));
            rt.push(Op::SStore);
        }

        // Lower statements
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::Require { cond, .. } => {
                        emit_val_ops(cond, &param_offsets, &mut layout, &mut rt);
                        rt.push(Op::IsZero);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                    }
                    MirStmt::Assign { target, value } => {
                        match target {
                            MirValue::Index { base, index } => {
                                let base_slot = match base.as_ref() {
                                    MirValue::Field { base: b, field: f } => layout.slot_of_field(b, f),
                                    MirValue::Local(n) => layout.slot_of(n),
                                    _ => 1,
                                };
                                emit_val_ops(value, &param_offsets, &mut layout, &mut rt);
                                emit_val_ops(index, &param_offsets, &mut layout, &mut rt);
                                rt.push(push_u64(base_slot));
                                rt.push(Op::Add);
                                // Prevent index wrap-around onto reentrancy guard slot 0
                                rt.push(Op::Dup1);
                                rt.push(push_u64(base_slot));
                                rt.push(Op::Swap1);
                                rt.push(Op::Lt);
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);
                                rt.push(Op::SStore);
                            }
                            MirValue::Field { base, field } => {
                                let slot = layout.slot_of_field(base, field);
                                emit_val_ops(value, &param_offsets, &mut layout, &mut rt);
                                rt.push(push_u64(slot));
                                rt.push(Op::SStore);
                            }
                            MirValue::Local(n) => {
                                let slot = layout.slot_of(n);
                                emit_val_ops(value, &param_offsets, &mut layout, &mut rt);
                                rt.push(push_u64(slot));
                                rt.push(Op::SStore);
                            }
                            _ => {}
                        }
                    }
                    MirStmt::CheckedBinOp { dst, op, lhs, rhs, .. } => {
                        let dst_slot = layout.slot_of_field(&func.name, dst);
                        emit_val_ops(rhs, &param_offsets, &mut layout, &mut rt);
                        emit_val_ops(lhs, &param_offsets, &mut layout, &mut rt);
                        // Stack top: [..., rhs, lhs]
                        match op {
                            MirBinOp::Add => {
                                // safeAdd: stack is [rhs, lhs] -> sum = lhs + rhs; if sum < lhs revert
                                rt.push(Op::Add);        // [sum]
                                rt.push(Op::Dup1);       // [sum, sum]
                                emit_val_ops(lhs, &param_offsets, &mut layout, &mut rt); // [sum, sum, lhs]
                                rt.push(Op::Swap1);      // [sum, lhs, sum]
                                rt.push(Op::Lt);         // [sum, sum < lhs]
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);      // [sum]
                            }
                            MirBinOp::Sub => {
                                // safeSub: if lhs < rhs revert; lhs - rhs
                                rt.push(Op::Dup2);       // [rhs, lhs, rhs]
                                rt.push(Op::Dup2);       // [rhs, lhs, rhs, lhs]
                                rt.push(Op::Lt);         // [rhs, lhs, lhs < rhs]
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);
                                rt.push(Op::Sub);        // [lhs - rhs]
                            }
                            MirBinOp::Mul => {
                                // safeMul: stack is [rhs, lhs]
                                // if lhs != 0 && (lhs * rhs) / lhs != rhs -> revert
                                rt.push(Op::Dup2);       // [rhs, lhs, rhs]
                                rt.push(Op::Dup2);       // [rhs, lhs, rhs, lhs]
                                rt.push(Op::Mul);        // [rhs, lhs, prod]
                                rt.push(Op::Dup2);       // [rhs, lhs, prod, lhs]
                                rt.push(Op::IsZero);     // [rhs, lhs, prod, lhs==0]
                                rt.push(Op::PushLabelDyn(format!("mul_ok_{idx}_{dst}")));
                                rt.push(Op::JumpI);      // [rhs, lhs, prod]
                                rt.push(Op::Dup1);       // [rhs, lhs, prod, prod]
                                rt.push(Op::Dup3);       // [rhs, lhs, prod, prod, lhs]
                                rt.push(Op::Swap1);      // [rhs, lhs, prod, lhs, prod]
                                rt.push(Op::Div);        // [rhs, lhs, prod, prod/lhs]
                                rt.push(Op::Dup4);       // [rhs, lhs, prod, prod/lhs, rhs]
                                rt.push(Op::Eq);         // [rhs, lhs, prod, prod/lhs == rhs]
                                rt.push(Op::IsZero);     // [rhs, lhs, prod, overflow?]
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);      // [rhs, lhs, prod]
                                rt.push(Op::LabelDyn(format!("mul_ok_{idx}_{dst}")));
                                rt.push(Op::JumpDest);   // [rhs, lhs, prod]
                                rt.push(Op::Swap1);      // [rhs, prod, lhs]
                                rt.push(Op::Pop);        // [rhs, prod]
                                rt.push(Op::Swap1);      // [prod, rhs]
                                rt.push(Op::Pop);        // [prod]
                            }
                            MirBinOp::Div => {
                                // safeDiv: if rhs == 0 revert; lhs / rhs
                                rt.push(Op::Dup2);       // [rhs, lhs, rhs]
                                rt.push(Op::IsZero);     // [rhs, lhs, rhs == 0]
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);
                                rt.push(Op::Div);
                            }
                            MirBinOp::Rem => {
                                // safeMod: if rhs == 0 revert; lhs % rhs
                                rt.push(Op::Dup2);
                                rt.push(Op::IsZero);
                                rt.push(Op::PushLabel("revert_err"));
                                rt.push(Op::JumpI);
                                rt.push(Op::Mod);
                            }
                            MirBinOp::Eq => rt.push(Op::Eq),
                            MirBinOp::Lt => rt.push(Op::Lt),
                            MirBinOp::Gt => rt.push(Op::Gt),
                            MirBinOp::And => rt.push(Op::And),
                            MirBinOp::Or => rt.push(Op::Or),
                            _ => rt.push(Op::Add),
                        }
                        rt.push(push_u64(dst_slot));
                        rt.push(Op::SStore);
                    }
                    MirStmt::Transfer { amount, from, to } => {
                        let from_slot = match from {
                            MirValue::Local(n) => layout.slot_of_field(n, "amount"),
                            MirValue::Field { base, field } => layout.slot_of_field(base, field),
                            _ => 1,
                        };
                        let to_slot = match to {
                            MirValue::Local(n) => layout.slot_of_field(n, "amount"),
                            MirValue::Field { base, field } => layout.slot_of_field(base, field),
                            _ => 2,
                        };
                        // if gt(amount, sload(from_slot)) revert
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SLoad);
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(Op::Gt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        // sload(from_slot) - amount -> sstore(from_slot)
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SLoad);
                        rt.push(Op::Sub);
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SStore);
                        // sload(to_slot) + amount -> sstore(to_slot)
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(push_u64(to_slot));
                        rt.push(Op::SLoad);
                        rt.push(Op::Add);
                        rt.push(push_u64(to_slot));
                        rt.push(Op::SStore);
                    }
                    MirStmt::Mint { amount, to } => {
                        let to_slot = match to {
                            MirValue::Local(n) => layout.slot_of_field(n, "amount"),
                            MirValue::Field { base, field } => layout.slot_of_field(base, field),
                            _ => 2,
                        };
                        // safeAdd: sum = to_bal + amount; if sum < to_bal -> revert
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(push_u64(to_slot));
                        rt.push(Op::SLoad);
                        rt.push(Op::Add);
                        rt.push(Op::Dup1);
                        rt.push(push_u64(to_slot));
                        rt.push(Op::SLoad);
                        rt.push(Op::Swap1);
                        rt.push(Op::Lt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        rt.push(push_u64(to_slot));
                        rt.push(Op::SStore);
                    }
                    MirStmt::Burn { amount, from } => {
                        let from_slot = match from {
                            MirValue::Local(n) => layout.slot_of_field(n, "amount"),
                            MirValue::Field { base, field } => layout.slot_of_field(base, field),
                            _ => 1,
                        };
                        // safeSub: if from_bal < amount -> revert
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SLoad);
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(Op::Gt);
                        rt.push(Op::PushLabel("revert_err"));
                        rt.push(Op::JumpI);
                        emit_val_ops(amount, &param_offsets, &mut layout, &mut rt);
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SLoad);
                        rt.push(Op::Sub);
                        rt.push(push_u64(from_slot));
                        rt.push(Op::SStore);
                    }
                    MirStmt::Emit { event_name, .. } => {
                        rt.push(Op::Push4(function_selector(event_name)));
                        rt.push(Op::Push0);
                        rt.push(Op::Push0);
                        rt.push(Op::Log1);
                    }
                    _ => {}
                }
            }
        }

        // Reentrancy guard exit
        rt.push(Op::Push0);
        rt.push(push_u64(REENTRANCY_GUARD_SLOT));
        rt.push(if use_transient_guard { Op::TStore } else { Op::SStore });

        if func.ret_ty != MirType::Unit {
            if let Some(MirTerminator::Return(Some(v))) = func.blocks.last().map(|b| &b.terminator) {
                match v {
                    MirValue::Local(n) if !param_offsets.contains_key(n) => {
                        let slot = layout.slot_of_field(&func.name, n);
                        rt.push(push_u64(slot));
                        rt.push(Op::SLoad);
                    }
                    _ => emit_val_ops(v, &param_offsets, &mut layout, &mut rt),
                }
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
    if let Some(init) = &mir.init {
        if !init.params.is_empty() {
            let args_bytes = (init.params.len() * 32) as u64;
            // codecopy(0, sub(codesize(), args_bytes), args_bytes)
            init_ops.push(push_u64(args_bytes));
            init_ops.push(push_u64(args_bytes));
            init_ops.push(Op::CodeSize);
            init_ops.push(Op::Sub);
            init_ops.push(Op::Push0);
            init_ops.push(Op::CodeCopy);

            let mut init_offsets = HashMap::new();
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

            for bb in &init.blocks {
                for stmt in &bb.stmts {
                    if let MirStmt::Assign { target, value } = stmt {
                        let slot = match target {
                            MirValue::Field { base, field } => layout.slot_of_field(base, field),
                            MirValue::Local(n) => layout.slot_of(n),
                            _ => 1,
                        };
                        match value {
                            MirValue::Local(n) => {
                                if let Some(&off) = init_offsets.get(n) {
                                    init_ops.push(push_u64(off));
                                    init_ops.push(Op::MLoad);
                                } else {
                                    init_ops.push(Op::Push0);
                                }
                            }
                            MirValue::Bool(true) => init_ops.push(Op::Push1(1)),
                            MirValue::Bool(false) => init_ops.push(Op::Push0),
                            MirValue::Int(s) => init_ops.push(push_decimal(s)),
                            _ => init_ops.push(Op::Push0),
                        }
                        init_ops.push(push_u64(slot));
                        init_ops.push(Op::SStore);
                    }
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

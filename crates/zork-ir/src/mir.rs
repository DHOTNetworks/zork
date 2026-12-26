//! Typed SSA / Control-Flow MIR (Mid-level Intermediate Representation) for Zork.
//!
//! Both `zork-backend-evm` (Yul) and `zork-backend-solana` (LLVM IR/SBF),
//! as well as `zork-verify` (Z3 SMT-LIB2), can lower directly from `MirModule`.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirType {
    Bool,
    Uint(u16),
    Int(u16),
    Amount { bits: u16, decimals: u8 },
    Address,
    String,
    Bytes,
    List(Box<MirType>),
    Array { elem: Box<MirType>, len: u64 },
    Map { key: Box<MirType>, value: Box<MirType> },
    Record(String),
    Unit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirEvent {
    pub name: String,
    pub params: Vec<(String, MirType)>,
    pub indexed: Vec<bool>,
}

impl MirEvent {
    pub fn is_indexed(&self, idx: usize) -> bool {
        self.indexed.get(idx).copied().unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirModule {
    pub name: String,
    pub version: u64,
    pub events: Vec<MirEvent>,
    pub singleton_records: BTreeSet<String>,
    pub record_seeds: BTreeMap<String, Vec<MirValue>>,
    pub init: Option<MirFunction>,
    pub functions: Vec<MirFunction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirFunction {
    pub name: String,
    pub is_action: bool,
    pub is_payable: bool,
    pub automated: bool,
    pub automated_interval: Option<MirValue>,
    pub auth_check: Option<MirValue>,
    pub params: Vec<(String, MirType, bool)>,
    pub ret_ty: MirType,
    pub blocks: Vec<MirBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirBlock {
    pub id: usize,
    pub stmts: Vec<MirStmt>,
    pub terminator: MirTerminator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirValue {
    Local(String),
    Field { base: String, field: String },
    Index { base: Box<MirValue>, index: Box<MirValue> },
    MapLiteral(Vec<(MirValue, MirValue)>),
    Not(Box<MirValue>),
    Binary { op: MirBinOp, lhs: Box<MirValue>, rhs: Box<MirValue> },
    Bool(bool),
    Int(String),
    Str(String),
    Caller,
    Owner,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirStmt {
    Require { cond: MirValue, reason: Option<String> },
    Assign { target: MirValue, value: MirValue },
    CheckedBinOp { dst: String, op: MirBinOp, lhs: MirValue, rhs: MirValue, ty: MirType },
    Transfer { amount: MirValue, from: MirValue, to: MirValue },
    Mint { amount: MirValue, to: MirValue },
    Burn { amount: MirValue, from: MirValue },
    Create { type_name: String },
    Destroy { target: MirValue },
    ExternalCall { target: String, args: Vec<MirValue> },
    Emit { event_name: String, args: Vec<MirValue> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirTerminator {
    Return(Option<MirValue>),
    Jump(usize),
    Branch { cond: MirValue, then_bb: usize, else_bb: usize },
    Revert(String),
}

/// Splits an optional typed integer suffix (`u8`..`u256`, `i8`..`i256`) from an integer literal.
/// Returns `(digits_part, Some(suffix))` when a recognized suffix is present, or `(trimmed, None)`.
pub fn split_int_suffix(s: &str) -> (&str, Option<&str>) {
    let trimmed = s.trim();
    const SUFFIXES: &[&str] = &[
        "u128", "u256", "i128", "i256", "u16", "u32", "u64", "i16", "i32", "i64", "u8", "i8",
    ];
    for &suffix in SUFFIXES {
        if let Some(digits) = trimmed.strip_suffix(suffix) {
            if !digits.is_empty() && digits != "-" && !digits.eq_ignore_ascii_case("0x") && !digits.eq_ignore_ascii_case("-0x") {
                return (digits, Some(suffix));
            }
        }
    }
    (trimmed, None)
}

/// Maps a typed integer literal suffix (`u8`..`u256`, `i8`..`i256`) to its corresponding `MirType`.
pub fn int_suffix_to_mir_type(suffix: &str) -> Option<MirType> {
    Some(match suffix {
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
        _ => return None,
    })
}

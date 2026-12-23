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

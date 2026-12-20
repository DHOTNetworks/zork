//! Typed SSA Zork IR shared by the safety checker, verifier, and dual backends.

pub mod mir;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirModule {
    pub name: String,
    pub version: u64,
    pub entities: Vec<ZirRecord>,
    pub resources: Vec<ZirRecord>,
    pub events: Vec<ZirEvent>,
    pub invariants: Vec<ZirInvariant>,
    pub actions: Vec<ZirAction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirRecord {
    pub name: String,
    pub is_resource: bool,
    pub fields: Vec<ZirField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirField {
    pub name: String,
    pub ty: String,
    pub decimals: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirEvent {
    pub name: String,
    pub fields: Vec<ZirField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirInvariant {
    pub name: String,
    pub condition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirParam {
    pub name: String,
    pub ty: String,
    pub is_mut: bool,
    pub is_resource: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirAction {
    pub name: String,
    pub auth: String,
    pub params: Vec<ZirParam>,
    pub requires: Vec<String>,
    pub effects: Vec<ZirInstr>,
    pub emits: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZirInstr {
    Assign { target: String, expr: String },
    Transfer { amount: String, from: String, to: String },
    Mint { amount: String, to: String },
    Burn { amount: String, from: String },
    Create { type_name: String },
    Destroy { target: String },
    ExternalCall { target: String },
    Fail { reason: String },
    Return { value: Option<String> },
}

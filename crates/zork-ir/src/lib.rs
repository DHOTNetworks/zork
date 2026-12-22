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
    pub init: Option<ZirInit>,
    pub actions: Vec<ZirAction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirInit {
    pub params: Vec<ZirParam>,
    pub requires: Vec<String>,
    pub effects: Vec<ZirInstr>,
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
    pub default: Option<String>,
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
    Let { name: String, expr: String },
    If {
        cond: String,
        then_effects: Vec<ZirInstr>,
        else_effects: Vec<ZirInstr>,
    },
    Transfer { amount: String, from: String, to: String },
    Mint { amount: String, to: String },
    Burn { amount: String, from: String },
    Create { type_name: String },
    Destroy { target: String },
    ExternalCall { target: String },
    CallWithArgs { target: String, args: Vec<String> },
    Ensure { expr: String },
    Fail { reason: String },
    Return { value: Option<String> },
}

/// Additive semantic metadata accompanying a `ZirModule` without altering
/// existing `ZirModule` struct literal signatures.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZirMetadata {
    pub upgradeable: Option<String>,
    pub implements: Vec<String>,
    pub consts: Vec<ZirConst>,
    pub roles: Vec<ZirRole>,
    pub enums: Vec<ZirEnum>,
    pub helpers: Vec<ZirHelper>,
    pub action_meta: Vec<ZirActionMeta>,
    pub field_meta: Vec<ZirFieldMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirConst {
    pub name: String,
    pub ty: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirRole {
    pub name: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirEnum {
    pub name: String,
    pub variants: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirHelper {
    pub name: String,
    pub params: Vec<ZirParam>,
    pub ret_ty: Option<String>,
    pub effects: Vec<ZirInstr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirAutomation {
    pub interval: String,
    pub condition: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirActionMeta {
    pub name: String,
    pub ret_ty: Option<String>,
    pub automated: Option<ZirAutomation>,
    pub ensures: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZirFieldMeta {
    pub record_name: String,
    pub field_name: String,
    pub full_ty: String,
    pub bits: Option<u16>,
    pub is_signed: bool,
    pub array_len: Option<u64>,
    pub key_ty: Option<String>,
    pub val_ty: Option<String>,
}

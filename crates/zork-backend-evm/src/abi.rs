//! Deterministic EVM storage slot layout and real Ethereum Keccak-256 ABI selectors.

use std::collections::{HashMap, HashSet};

use zork_ir::mir::{MirBinOp, MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};

/// Slot 0 is always reserved for the compiler-managed reentrancy guard.
pub const REENTRANCY_GUARD_SLOT: u64 = 0;
/// Slot 1 is always reserved for the contract deployer (`owner`).
pub const OWNER_SLOT: u64 = 1;

#[derive(Debug, Clone)]
pub struct StorageLayout {
    pub slots: HashMap<String, u64>,
    pub record_names: HashSet<String>,
    pub next_slot: u64,
}

impl StorageLayout {
    pub fn from_mir(mir: &MirModule) -> Self {
        let mut layout = Self {
            slots: HashMap::new(),
            record_names: HashSet::new(),
            next_slot: 2u64,
        };
        if let Some(init) = &mir.init {
            for (_, ty, _) in &init.params {
                if let MirType::Record(r) = ty {
                    layout.record_names.insert(r.clone());
                }
            }
        }
        for func in &mir.functions {
            for (name, ty, _) in &func.params {
                if let MirType::Record(r) = ty {
                    layout.record_names.insert(r.clone());
                    if !is_singleton_param(mir, ty) && !layout.slots.contains_key(name) {
                        layout.slots.insert(name.clone(), layout.next_slot);
                        layout.next_slot += 1;
                    }
                }
            }
        }
        // Preallocate field slots deterministically (init first, then runtime)
        // so Yul and native EVM bytecode always share identical storage layouts.
        if let Some(init) = &mir.init {
            layout.preallocate_fn(init);
        }
        for func in &mir.functions {
            layout.preallocate_fn(func);
        }
        layout
    }

    pub fn record_params_of(func: &MirFunction) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for (name, ty, _) in &func.params {
            if let MirType::Record(r) = ty {
                map.insert(name.clone(), r.clone());
            }
        }
        map
    }

    fn preallocate_fn(&mut self, func: &MirFunction) {
        let rec_params = Self::record_params_of(func);
        if let Some(auth) = &func.auth_check {
            self.preallocate_val(auth, &rec_params);
        }
        if func.automated {
            self.slot_of_field(&func.name, "last_run");
        }
        if let Some(iv) = &func.automated_interval {
            self.preallocate_val(iv, &rec_params);
        }
        for bb in &func.blocks {
            for stmt in &bb.stmts {
                match stmt {
                    MirStmt::Require { cond, .. } => self.preallocate_val(cond, &rec_params),
                    MirStmt::Assign { target, value } => {
                        self.preallocate_val(target, &rec_params);
                        self.preallocate_val(value, &rec_params);
                    }
                    MirStmt::CheckedBinOp { dst, lhs, rhs, .. } => {
                        self.preallocate_val(lhs, &rec_params);
                        self.preallocate_val(rhs, &rec_params);
                        if !dst.starts_with("__tmp_") {
                            self.slot_of_field(&func.name, dst);
                        }
                    }
                    MirStmt::Create { type_name } => {
                        self.slot_of_field("__count", type_name);
                    }
                    MirStmt::Destroy { target } => {
                        self.preallocate_val(target, &rec_params);
                        let rec_name = match target {
                            MirValue::Local(n) => rec_params
                                .get(n)
                                .map(|s| s.as_str())
                                .unwrap_or("record"),
                            _ => "record",
                        };
                        self.slot_of_field("__destroyed", rec_name);
                    }
                    MirStmt::Transfer { amount, from, to } => {
                        self.preallocate_val(amount, &rec_params);
                        self.preallocate_res(from, &rec_params);
                        self.preallocate_res(to, &rec_params);
                    }
                    MirStmt::Mint { amount, to } => {
                        self.preallocate_val(amount, &rec_params);
                        self.preallocate_res(to, &rec_params);
                    }
                    MirStmt::Burn { amount, from } => {
                        self.preallocate_val(amount, &rec_params);
                        self.preallocate_res(from, &rec_params);
                    }
                    MirStmt::Emit { args, .. } => {
                        for arg in args {
                            self.preallocate_val(arg, &rec_params);
                        }
                    }
                    _ => {}
                }
            }
            match &bb.terminator {
                MirTerminator::Return(Some(v)) => self.preallocate_val(v, &rec_params),
                MirTerminator::Branch { cond, .. } => self.preallocate_val(cond, &rec_params),
                _ => {}
            }
        }
    }

    fn preallocate_res(&mut self, val: &MirValue, rec_params: &HashMap<String, String>) {
        match val {
            MirValue::Local(n) => {
                let base = rec_params.get(n).map(|s| s.as_str()).unwrap_or(n.as_str());
                self.slot_of_field(base, "amount");
            }
            MirValue::Field { base, field } => {
                let key = rec_params.get(base).map(|s| s.as_str()).unwrap_or(base.as_str());
                self.slot_of_field(key, field);
            }
            other => self.preallocate_val(other, rec_params),
        }
    }

    fn preallocate_val(&mut self, val: &MirValue, rec_params: &HashMap<String, String>) {
        match val {
            MirValue::Field { base, field } => {
                let key = rec_params.get(base).map(|s| s.as_str()).unwrap_or(base.as_str());
                self.slot_of_field(key, field);
            }
            MirValue::Index { base, index } => {
                self.preallocate_val(base, rec_params);
                self.preallocate_val(index, rec_params);
            }
            MirValue::MapLiteral(entries) => {
                for (k, v) in entries {
                    self.preallocate_val(k, rec_params);
                    self.preallocate_val(v, rec_params);
                }
            }
            MirValue::Not(inner) => self.preallocate_val(inner, rec_params),
            MirValue::Binary { lhs, rhs, .. } => {
                self.preallocate_val(lhs, rec_params);
                self.preallocate_val(rhs, rec_params);
            }
            _ => {}
        }
    }

    pub fn slot_of(&self, key: &str) -> u64 {
        *self.slots.get(key).unwrap_or(&0)
    }

    /// Allocates or retrieves a unique, collision-free slot for `(base, field)`.
    pub fn slot_of_field(&mut self, base: &str, field: &str) -> u64 {
        let key = format!("{base}.{field}");
        if let Some(&slot) = self.slots.get(&key) {
            return slot;
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        self.slots.insert(key, slot);
        slot
    }
}

/// Returns `true` when `ty` refers to a `singleton entity` declared on `mir`.
pub fn is_singleton_param(mir: &MirModule, ty: &MirType) -> bool {
    matches!(ty, MirType::Record(name) if mir.singleton_records.contains(name))
}

/// Canonical Solidity ABI type name for a Zork `MirType`.
pub fn abi_type_name(ty: &MirType) -> String {
    match ty {
        MirType::Bool => "bool".to_string(),
        MirType::Uint(b) => format!("uint{b}"),
        MirType::Int(b) => format!("int{b}"),
        MirType::Amount { bits, .. } => format!("uint{bits}"),
        MirType::Address => "address".to_string(),
        MirType::String => "string".to_string(),
        MirType::Bytes => "bytes".to_string(),
        MirType::List(elem) => format!("{}[]", abi_type_name(elem)),
        MirType::Array { elem, len } => format!("{}[{len}]", abi_type_name(elem)),
        MirType::Map { .. } => "bytes32".to_string(),
        MirType::Record(_) => "bytes32".to_string(),
        MirType::Unit => "".to_string(),
    }
}

/// Standard Ethereum 4-byte function selector: `keccak256(signature)[..4]`.
pub fn function_selector(signature: &str) -> u32 {
    let hash = keccak256(signature.as_bytes());
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]])
}

/// Canonical Ethereum event signature `Event(type1,type2,...)`.
/// Falls back to `event_name` when no declaration is present in `mir.events`.
pub fn event_signature(event_name: &str, mir: &MirModule) -> String {
    if let Some(ev) = mir.events.iter().find(|e| e.name == event_name) {
        let param_tys: Vec<String> = ev.params.iter().map(|(_, t)| abi_type_name(t)).collect();
        format!("{event_name}({})", param_tys.join(","))
    } else {
        event_name.to_string()
    }
}

/// Standard Ethereum 32-byte event topic: `keccak256(signature)`.
pub fn event_topic(signature: &str) -> [u8; 32] {
    keccak256(signature.as_bytes())
}

/// Returns `true` for ABI types encoded with head/tail offsets in non-indexed event data.
pub fn is_dynamic_abi_type(ty: &MirType) -> bool {
    matches!(ty, MirType::String | MirType::Bytes)
}

/// ABI-encodes a dynamic byte payload (`string` / `bytes`) into right-zero-padded 32-byte words.
/// Returns `(byte_length, data_words)`.
pub fn abi_encode_dynamic_words(bytes: &[u8]) -> (usize, Vec<[u8; 32]>) {
    let mut words = Vec::with_capacity(bytes.len().div_ceil(32));
    for chunk in bytes.chunks(32) {
        let mut word = [0u8; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        words.push(word);
    }
    (bytes.len(), words)
}

// Pure-Rust Ethereum Keccak-256 (0x01 padding, NOT SHA3-256 0x06 padding).
const KECCAKF_RNDC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAKF_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAKF_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAKF_RNDC {
        let mut bc = [0u64; 5];
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAKF_PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(KECCAKF_ROTC[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            let mut b = [0u64; 5];
            b.copy_from_slice(&st[j..(5 + j)]);
            for i in 0..5 {
                st[j + i] ^= (!b[(i + 1) % 5]) & b[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

pub fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136; // (1600 - 2*256) / 8
    let mut state = [0u64; 25];
    let mut block = [0u8; RATE];
    let mut offset = 0usize;

    for &b in input {
        block[offset] = b;
        offset += 1;
        if offset == RATE {
            for i in 0..(RATE / 8) {
                state[i] ^= u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
            }
            keccak_f1600(&mut state);
            block = [0u8; RATE];
            offset = 0;
        }
    }

    // Ethereum Keccak-256 domain padding (0x01 ... 0x80)
    block[offset] ^= 0x01;
    block[RATE - 1] ^= 0x80;
    for i in 0..(RATE / 8) {
        state[i] ^= u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

/// Parses an integer literal (decimal, `0x` hex, or negative `-...`) into 256-bit
/// big-endian two's complement bytes.
pub fn parse_int_256_be(s: &str) -> [u8; 32] {
    let (trimmed, _) = zork_ir::mir::split_int_suffix(s);
    let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest.trim())
    } else {
        (false, trimmed)
    };
    let mut acc = [0u8; 32];
    if let Some(hex) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let mut h = hex.replace('_', "");
        if h.is_empty() {
            return acc;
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
                    return acc;
                }
            }
        }
        let copy_len = bytes.len().min(32);
        acc[32 - copy_len..].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    } else {
        let clean = body.replace('_', "");
        if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit()) {
            return acc;
        }
        for ch in clean.bytes() {
            let digit = (ch - b'0') as u16;
            let mut carry = digit;
            for byte in acc.iter_mut().rev() {
                let val = (*byte as u16) * 10 + carry;
                *byte = (val & 0xff) as u8;
                carry = val >> 8;
            }
        }
    }
    if neg && acc.iter().any(|&b| b != 0) {
        for b in &mut acc {
            *b = !*b;
        }
        let mut carry = 1u16;
        for b in acc.iter_mut().rev() {
            let sum = (*b as u16) + carry;
            *b = (sum & 0xff) as u8;
            carry = sum >> 8;
            if carry == 0 {
                break;
            }
        }
    }
    acc
}

pub fn mir_type_bits(ty: &MirType) -> Option<u16> {
    match ty {
        MirType::Uint(b) | MirType::Int(b) | MirType::Amount { bits: b, .. } => Some(*b),
        _ => None,
    }
}

pub fn is_signed_mir_type(ty: &MirType) -> bool {
    matches!(ty, MirType::Int(_))
}

#[derive(Debug, Clone, Default)]
pub struct ModuleTypeInfo {
    pub field_types: HashMap<(String, String), MirType>,
    pub local_types: HashMap<(String, String), MirType>,
    pub res_balance_types: HashMap<String, MirType>,
}

impl ModuleTypeInfo {
    pub fn from_mir(mir: &MirModule) -> Self {
        let mut info = Self::default();
        let all_fns: Vec<&MirFunction> = mir.init.iter().chain(mir.functions.iter()).collect();
        for func in &all_fns {
            for (pname, pty, _) in &func.params {
                info.local_types
                    .insert((func.name.clone(), pname.clone()), pty.clone());
            }
        }
        for _pass in 0..3 {
            for func in &all_fns {
                let rec_params = StorageLayout::record_params_of(func);
                for bb in &func.blocks {
                    for stmt in &bb.stmts {
                        match stmt {
                            MirStmt::CheckedBinOp {
                                dst,
                                op,
                                lhs,
                                rhs,
                                ty,
                            } => {
                                info.local_types
                                    .insert((func.name.clone(), dst.clone()), ty.clone());
                                let is_arith = matches!(
                                    op,
                                    MirBinOp::Add
                                        | MirBinOp::Sub
                                        | MirBinOp::Mul
                                        | MirBinOp::Div
                                        | MirBinOp::Rem
                                );
                                if is_arith && mir_type_bits(ty).is_some() {
                                    for side in [lhs, rhs] {
                                        if let MirValue::Field { base, field } = side {
                                            let rec = rec_params
                                                .get(base)
                                                .cloned()
                                                .unwrap_or_else(|| base.clone());
                                            info.field_types
                                                .entry((rec, field.clone()))
                                                .or_insert_with(|| ty.clone());
                                        }
                                    }
                                }
                            }
                            MirStmt::Assign { target, value } => {
                                let vt = info.infer_val_type(&func.name, value, &rec_params);
                                let tt = info.infer_val_type(&func.name, target, &rec_params);
                                if let Some(t) = vt {
                                    info.record_val_type(&func.name, target, t, &rec_params);
                                } else if let Some(t) = tt {
                                    info.record_val_type(&func.name, value, t, &rec_params);
                                }
                            }
                            MirStmt::Transfer { amount, from, to } => {
                                info.propagate_resource_op(&func.name, amount, from, &rec_params);
                                info.propagate_resource_op(&func.name, amount, to, &rec_params);
                            }
                            MirStmt::Mint { amount, to } => {
                                info.propagate_resource_op(&func.name, amount, to, &rec_params);
                            }
                            MirStmt::Burn { amount, from } => {
                                info.propagate_resource_op(&func.name, amount, from, &rec_params);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        info
    }

    fn record_val_type(
        &mut self,
        func_name: &str,
        val: &MirValue,
        ty: MirType,
        rec_params: &HashMap<String, String>,
    ) {
        match val {
            MirValue::Local(n) => {
                self.local_types
                    .entry((func_name.to_string(), n.clone()))
                    .or_insert(ty);
            }
            MirValue::Field { base, field } => {
                let rec = rec_params
                    .get(base)
                    .cloned()
                    .unwrap_or_else(|| base.clone());
                self.field_types
                    .entry((rec, field.clone()))
                    .or_insert(ty);
            }
            _ => {}
        }
    }

    fn propagate_resource_op(
        &mut self,
        func_name: &str,
        amount: &MirValue,
        res: &MirValue,
        rec_params: &HashMap<String, String>,
    ) {
        let amt_ty = self
            .infer_val_type(func_name, amount, rec_params)
            .filter(|t| mir_type_bits(t).is_some());
        let res_ty = self.infer_res_type(func_name, res, rec_params);
        if let Some(t) = amt_ty {
            self.record_res_type(res, t, rec_params);
        } else if let Some(t) = res_ty {
            self.record_val_type(func_name, amount, t, rec_params);
        }
    }

    fn record_res_type(
        &mut self,
        res: &MirValue,
        ty: MirType,
        rec_params: &HashMap<String, String>,
    ) {
        match res {
            MirValue::Local(n) => {
                let rec = rec_params.get(n).cloned().unwrap_or_else(|| n.clone());
                self.res_balance_types.entry(rec.clone()).or_insert_with(|| ty.clone());
                self.field_types.entry((rec, "amount".to_string())).or_insert(ty);
            }
            MirValue::Field { base, field } => {
                let rec = rec_params
                    .get(base)
                    .cloned()
                    .unwrap_or_else(|| base.clone());
                self.field_types.entry((rec, field.clone())).or_insert(ty);
            }
            _ => {}
        }
    }

    pub fn infer_res_type(
        &self,
        func_name: &str,
        res: &MirValue,
        rec_params: &HashMap<String, String>,
    ) -> Option<MirType> {
        match res {
            MirValue::Local(n) => {
                let rec = rec_params.get(n).map(|s| s.as_str()).unwrap_or(n.as_str());
                self.res_balance_types
                    .get(rec)
                    .cloned()
                    .or_else(|| self.field_types.get(&(rec.to_string(), "amount".to_string())).cloned())
            }
            MirValue::Field { base, field } => {
                let rec = rec_params.get(base).map(|s| s.as_str()).unwrap_or(base.as_str());
                self.field_types.get(&(rec.to_string(), field.clone())).cloned()
            }
            other => self.infer_val_type(func_name, other, rec_params),
        }
    }

    pub fn infer_val_type(
        &self,
        func_name: &str,
        val: &MirValue,
        rec_params: &HashMap<String, String>,
    ) -> Option<MirType> {
        match val {
            MirValue::Local(n) => {
                if n == "timestamp" && !self.local_types.contains_key(&(func_name.to_string(), n.clone())) {
                    Some(MirType::Uint(64))
                } else if n == "msg_value" && !self.local_types.contains_key(&(func_name.to_string(), n.clone())) {
                    Some(MirType::Uint(256))
                } else {
                    self.local_types
                        .get(&(func_name.to_string(), n.clone()))
                        .cloned()
                }
            }
            MirValue::Field { base, field } => {
                let rec = rec_params.get(base).map(|s| s.as_str()).unwrap_or(base.as_str());
                self.field_types.get(&(rec.to_string(), field.clone())).cloned()
            }
            MirValue::Bool(_) => Some(MirType::Bool),
            MirValue::Caller | MirValue::Owner => Some(MirType::Address),
            MirValue::Str(_) => Some(MirType::String),
            MirValue::Int(s) => {
                let (digits, suffix) = zork_ir::mir::split_int_suffix(s);
                if let Some(ty) = suffix.and_then(zork_ir::mir::int_suffix_to_mir_type) {
                    Some(ty)
                } else if digits.starts_with('-') {
                    Some(MirType::Int(256))
                } else {
                    None
                }
            }
            MirValue::Not(_) => Some(MirType::Bool),
            MirValue::Binary { op, lhs, rhs } => match op {
                MirBinOp::Eq
                | MirBinOp::NotEq
                | MirBinOp::Lt
                | MirBinOp::LtEq
                | MirBinOp::Gt
                | MirBinOp::GtEq
                | MirBinOp::And
                | MirBinOp::Or => Some(MirType::Bool),
                _ => self
                    .infer_val_type(func_name, lhs, rec_params)
                    .or_else(|| self.infer_val_type(func_name, rhs, rec_params)),
            },
            _ => None,
        }
    }

    pub fn is_signed_val(
        &self,
        func_name: &str,
        val: &MirValue,
        rec_params: &HashMap<String, String>,
    ) -> bool {
        self.infer_val_type(func_name, val, rec_params)
            .is_some_and(|t| is_signed_mir_type(&t))
    }

    pub fn transfer_check_bits(
        &self,
        func_name: &str,
        amount: &MirValue,
        to: &MirValue,
        rec_params: &HashMap<String, String>,
    ) -> Option<u16> {
        self.infer_res_type(func_name, to, rec_params)
            .and_then(|t| mir_type_bits(&t))
            .or_else(|| {
                self.infer_val_type(func_name, amount, rec_params)
                    .and_then(|t| mir_type_bits(&t))
            })
            .filter(|&b| b < 256)
    }
}

/// Resolved EVM target address, ABI selector, and encoded arguments for `MirStmt::ExternalCall`.
pub struct ResolvedExternalCall<'a> {
    pub callee: Option<MirValue>,
    pub selector: u32,
    pub sig: String,
    pub call_args: &'a [MirValue],
}

/// Resolves `call target(args...)` or `call callee::method(args...)` into an EVM ABI call.
pub fn resolve_external_call<'a>(
    target: &str,
    args: &'a [MirValue],
    func_name: &str,
    type_info: &ModuleTypeInfo,
    rec_params: &HashMap<String, String>,
) -> ResolvedExternalCall<'a> {
    let (callee, method_name, call_args) = if let Some((prefix, method)) = target.split_once("::") {
        (Some(MirValue::Local(prefix.to_string())), method, args)
    } else if !args.is_empty()
        && matches!(
            type_info.infer_val_type(func_name, &args[0], rec_params),
            Some(MirType::Address)
        )
    {
        (Some(args[0].clone()), target, &args[1..])
    } else {
        (None, target, args)
    };

    let arg_tys: Vec<String> = call_args
        .iter()
        .map(|a| {
            type_info
                .infer_val_type(func_name, a, rec_params)
                .as_ref()
                .map(abi_type_name)
                .unwrap_or_else(|| "uint256".to_string())
        })
        .collect();
    let sig = format!("{method_name}({})", arg_tys.join(","));
    let selector = function_selector(&sig);
    ResolvedExternalCall {
        callee,
        selector,
        sig,
        call_args,
    }
}

//! Deterministic EVM storage slot layout and real Ethereum Keccak-256 ABI selectors.

use std::collections::{HashMap, HashSet};

use zork_ir::mir::{MirFunction, MirModule, MirStmt, MirTerminator, MirType, MirValue};

/// Slot 0 is always reserved for the compiler-managed reentrancy guard.
pub const REENTRANCY_GUARD_SLOT: u64 = 0;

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
            next_slot: 1u64,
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
                    if !layout.slots.contains_key(name) {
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
                        self.slot_of_field(&func.name, dst);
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
            if let MirTerminator::Return(Some(v)) = &bb.terminator {
                self.preallocate_val(v, &rec_params);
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
    let mut words = Vec::with_capacity((bytes.len() + 31) / 32);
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
            for i in 0..5 {
                b[i] = st[j + i];
            }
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

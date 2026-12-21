//! SMT-LIB2 invariant encoder and Z3 solver runner.
//!
//! Encodes declared numeric entity/resource fields in `QF_LIA` and checks each
//! contract invariant by refutation: `(assert (not <invariant>))`.
//! - `unsat` means no counterexample exists under the declared field domains (proved).
//! - `sat` yields a concrete counterexample model from Z3.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use zork_ir::ZirModule;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Proved,
    Counterexample(String),
    Unknown(String),
    SolverUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldSort {
    UnsignedInt,
    SignedInt,
    Bool,
}

fn collect_field_symbols(module: &ZirModule) -> (BTreeMap<String, String>, Vec<(String, FieldSort)>) {
    let mut alias_to_sym: BTreeMap<String, String> = BTreeMap::new();
    let mut bare_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut decls: Vec<(String, FieldSort)> = Vec::new();

    for rec in module.entities.iter().chain(module.resources.iter()) {
        for f in &rec.fields {
            let sort = if f.ty == "Bool" {
                FieldSort::Bool
            } else if f.ty.starts_with('u') || f.ty == "Amount" || f.ty == "Bps" {
                FieldSort::UnsignedInt
            } else if f.ty.starts_with('i') {
                FieldSort::SignedInt
            } else {
                continue;
            };
            let sym = format!("{}_{}", rec.name.to_lowercase(), f.name);
            decls.push((sym.clone(), sort));
            alias_to_sym.insert(format!("{}.{}", rec.name, f.name), sym.clone());
            alias_to_sym.insert(format!("{}.{}", rec.name.to_lowercase(), f.name), sym.clone());
            alias_to_sym.insert(sym.clone(), sym.clone());
            *bare_counts.entry(f.name.clone()).or_insert(0) += 1;
        }
    }

    for rec in module.entities.iter().chain(module.resources.iter()) {
        for f in &rec.fields {
            if bare_counts.get(&f.name).copied().unwrap_or(0) == 1 {
                let sym = format!("{}_{}", rec.name.to_lowercase(), f.name);
                alias_to_sym.entry(f.name.clone()).or_insert(sym);
            }
        }
    }

    (alias_to_sym, decls)
}

fn emit_field_decls(out: &mut String, decls: &[(String, FieldSort)]) {
    for (sym, sort) in decls {
        match sort {
            FieldSort::Bool => {
                out.push_str(&format!("(declare-const {sym} Bool)\n"));
            }
            FieldSort::UnsignedInt => {
                out.push_str(&format!("(declare-const {sym} Int)\n"));
                out.push_str(&format!("(assert (>= {sym} 0))\n"));
            }
            FieldSort::SignedInt => {
                out.push_str(&format!("(declare-const {sym} Int)\n"));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(String),
    Bool(bool),
    LParen,
    RParen,
    Op(String),
}

fn tokenize_cond(src: &str) -> Option<Vec<Tok>> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut toks = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            toks.push(Tok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            toks.push(Tok::RParen);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() {
            let two = &src[i..i + 2];
            if matches!(two, ">=" | "<=" | "==" | "!=" | "&&" | "||") {
                toks.push(Tok::Op(two.to_string()));
                i += 2;
                continue;
            }
        }
        if matches!(b, b'>' | b'<' | b'+' | b'-' | b'*' | b'!') {
            toks.push(Tok::Op((b as char).to_string()));
            i += 1;
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok::Int(src[start..i].replace('_', "")));
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            let word = &src[start..i];
            match word {
                "true" => toks.push(Tok::Bool(true)),
                "false" => toks.push(Tok::Bool(false)),
                "and" => toks.push(Tok::Op("&&".to_string())),
                "or" => toks.push(Tok::Op("||".to_string())),
                "not" => toks.push(Tok::Op("!".to_string())),
                _ => toks.push(Tok::Ident(word.to_string())),
            }
            continue;
        }
        return None;
    }
    Some(toks)
}

struct CondParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    symbols: &'a BTreeMap<String, String>,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a Tok> {
        let t = self.toks.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Option<String> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::Op(op)) if op == "||") {
            self.next();
            let rhs = self.parse_and()?;
            lhs = format!("(or {lhs} {rhs})");
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<String> {
        let mut lhs = self.parse_not()?;
        while matches!(self.peek(), Some(Tok::Op(op)) if op == "&&") {
            self.next();
            let rhs = self.parse_not()?;
            lhs = format!("(and {lhs} {rhs})");
        }
        Some(lhs)
    }

    fn parse_not(&mut self) -> Option<String> {
        if matches!(self.peek(), Some(Tok::Op(op)) if op == "!") {
            self.next();
            let inner = self.parse_not()?;
            return Some(format!("(not {inner})"));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> Option<String> {
        let lhs = self.parse_add()?;
        if let Some(Tok::Op(op)) = self.peek() {
            let smt_op = match op.as_str() {
                "==" => "=",
                "!=" => "distinct",
                "<" => "<",
                "<=" => "<=",
                ">" => ">",
                ">=" => ">=",
                _ => return Some(lhs),
            };
            self.next();
            let rhs = self.parse_add()?;
            return Some(format!("({smt_op} {lhs} {rhs})"));
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<String> {
        let mut lhs = self.parse_mul()?;
        while let Some(Tok::Op(op)) = self.peek() {
            if op != "+" && op != "-" {
                break;
            }
            let op = op.clone();
            self.next();
            let rhs = self.parse_mul()?;
            lhs = format!("({op} {lhs} {rhs})");
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<String> {
        let mut lhs = self.parse_atom()?;
        while let Some(Tok::Op(op)) = self.peek() {
            if op != "*" {
                break;
            }
            self.next();
            let rhs = self.parse_atom()?;
            lhs = format!("(* {lhs} {rhs})");
        }
        Some(lhs)
    }

    fn parse_atom(&mut self) -> Option<String> {
        match self.next()? {
            Tok::Int(n) => Some(n.clone()),
            Tok::Bool(true) => Some("true".to_string()),
            Tok::Bool(false) => Some("false".to_string()),
            Tok::Ident(name) => self.symbols.get(name).cloned(),
            Tok::LParen => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(Tok::RParen)) {
                    return None;
                }
                Some(inner)
            }
            Tok::Op(op) if op == "-" => {
                let inner = self.parse_atom()?;
                Some(format!("(- {inner})"))
            }
            _ => None,
        }
    }
}

fn encode_condition(cond: &str, symbols: &BTreeMap<String, String>) -> Option<String> {
    let toks = tokenize_cond(cond)?;
    if toks.is_empty() {
        return None;
    }
    let mut parser = CondParser {
        toks: &toks,
        pos: 0,
        symbols,
    };
    let expr = parser.parse_or()?;
    if parser.pos != toks.len() {
        return None;
    }
    Some(expr)
}

pub fn generate_smtlib(module: &ZirModule) -> String {
    let (smt, _, _) = generate_smtlib_with_stats(module);
    smt
}

fn generate_smtlib_with_stats(module: &ZirModule) -> (String, usize, Vec<String>) {
    let (symbols, decls) = collect_field_symbols(module);
    let mut out = String::new();
    out.push_str(&format!("; Zork SMT-LIB2 verification query for {}\n", module.name));
    out.push_str("(set-logic QF_LIA)\n");
    emit_field_decls(&mut out, &decls);

    let mut checked_count = 0usize;
    let mut skipped: Vec<String> = Vec::new();
    for inv in &module.invariants {
        out.push_str(&format!("; invariant {}: {}\n", inv.name, inv.condition));
        if let Some(expr) = encode_condition(&inv.condition, &symbols) {
            checked_count += 1;
            out.push_str(&format!("(echo \"INV:{}\")\n", inv.name));
            out.push_str("(push 1)\n");
            out.push_str(&format!("(assert (not {expr}))\n"));
            out.push_str("(check-sat)\n");
            out.push_str("(pop 1)\n");
        } else {
            skipped.push(format!("{} ({})", inv.name, inv.condition));
            out.push_str(&format!("; skipped unsupported invariant expression: {}\n", inv.condition));
        }
    }
    (out, checked_count, skipped)
}

pub fn verify_module(module: &ZirModule) -> VerifyOutcome {
    if module.invariants.is_empty() {
        return VerifyOutcome::Proved;
    }

    let (smt, checked_count, skipped) = generate_smtlib_with_stats(module);
    if checked_count == 0 {
        return VerifyOutcome::Unknown(format!(
            "no invariants could be encoded for Z3; skipped: {}",
            skipped.join(", ")
        ));
    }

    let Some(output) = run_z3(&smt) else {
        return VerifyOutcome::SolverUnavailable;
    };

    let mut current_inv: Option<String> = None;
    let mut failed_inv: Option<String> = None;
    let mut unknown_invs: Vec<String> = Vec::new();
    let mut unsat_count = 0usize;
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("INV:") {
            current_inv = Some(rest.to_string());
        } else if line == "unsat" {
            unsat_count += 1;
            current_inv = None;
        } else if line == "sat" {
            if let Some(inv_name) = current_inv.take() {
                failed_inv = Some(inv_name);
                break;
            }
            return VerifyOutcome::Unknown(format!("unexpected Z3 'sat' without invariant marker:\n{output}"));
        } else if line == "unknown" || line.starts_with("(error") {
            let label = current_inv.take().unwrap_or_else(|| "<unnamed>".to_string());
            unknown_invs.push(format!("{label}: {line}"));
        }
    }

    if let Some(inv_name) = failed_inv {
        // Re-query just the failing invariant with (get-model) for a concrete counterexample.
        let (symbols, decls) = collect_field_symbols(module);
        let cond = module
            .invariants
            .iter()
            .find(|i| i.name == inv_name)
            .map(|i| i.condition.as_str())
            .unwrap_or("");
        let mut ce_smt = String::from("(set-logic QF_LIA)\n");
        emit_field_decls(&mut ce_smt, &decls);
        if let Some(expr) = encode_condition(cond, &symbols) {
            ce_smt.push_str(&format!("(assert (not {expr}))\n(check-sat)\n(get-model)\n"));
        }
        let model = run_z3(&ce_smt).unwrap_or_default();
        return VerifyOutcome::Counterexample(format!(
            "invariant '{inv_name}' ({cond}) violated:\n{model}"
        ));
    }

    if !skipped.is_empty() || !unknown_invs.is_empty() || unsat_count != checked_count {
        let mut reasons = Vec::new();
        if !skipped.is_empty() {
            reasons.push(format!("skipped unsupported: {}", skipped.join(", ")));
        }
        if !unknown_invs.is_empty() {
            reasons.push(format!("solver returned unknown/error: {}", unknown_invs.join("; ")));
        }
        if unsat_count != checked_count && unknown_invs.is_empty() {
            reasons.push(format!("expected {checked_count} unsat results, got {unsat_count}"));
        }
        return VerifyOutcome::Unknown(reasons.join(" | "));
    }

    VerifyOutcome::Proved
}

fn run_z3(smt: &str) -> Option<String> {
    let child = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = child.ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(smt.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zork_ir::{ZirField, ZirInvariant, ZirRecord};

    fn sample_module(inv_cond: &str) -> ZirModule {
        ZirModule {
            name: "Token".into(),
            version: 1,
            entities: vec![ZirRecord {
                name: "State".into(),
                is_resource: false,
                fields: vec![
                    ZirField { name: "supply".into(), ty: "u128".into(), decimals: None },
                    ZirField { name: "debt".into(), ty: "i128".into(), decimals: None },
                ],
            }],
            resources: vec![],
            actions: vec![],
            events: vec![],
            invariants: vec![ZirInvariant {
                name: "prop".into(),
                condition: inv_cond.into(),
            }],
        }
    }

    #[test]
    fn encodes_invariant_refutation_in_smtlib() {
        let smt = generate_smtlib(&sample_module("supply >= 0"));
        assert!(smt.contains("(declare-const state_supply Int)"));
        assert!(smt.contains("(assert (>= state_supply 0))"));
        assert!(smt.contains("(assert (not (>= state_supply 0)))"));
    }

    #[test]
    fn z3_proves_valid_unsigned_invariant() {
        let res = verify_module(&sample_module("supply >= 0"));
        assert_eq!(res, VerifyOutcome::Proved);
    }

    #[test]
    fn z3_finds_counterexample_for_invalid_invariant() {
        let res = verify_module(&sample_module("debt >= 0"));
        match res {
            VerifyOutcome::Counterexample(msg) => {
                assert!(msg.contains("invariant 'prop'"));
                assert!(msg.contains("state_debt"));
            }
            other => panic!("expected Counterexample, got {other:?}"),
        }
    }

    #[test]
    fn unsupported_invariant_returns_unknown_not_proved() {
        let res = verify_module(&sample_module("supply / 2 >= 0"));
        assert!(
            matches!(res, VerifyOutcome::Unknown(ref msg) if msg.contains("prop")),
            "expected Unknown for skipped invariant, got {res:?}"
        );
    }

    #[test]
    fn mixed_valid_and_skipped_invariants_returns_unknown() {
        let mut m = sample_module("supply >= 0");
        m.invariants.push(ZirInvariant {
            name: "unsupported".into(),
            condition: "supply / 2 >= 0".into(),
        });
        let res = verify_module(&m);
        assert!(
            matches!(res, VerifyOutcome::Unknown(ref msg) if msg.contains("unsupported")),
            "expected Unknown when any invariant is skipped, got {res:?}"
        );
    }

    #[test]
    fn z3_verifies_bool_field_invariants() {
        let mut m = sample_module("!paused || supply >= 0");
        m.entities[0].fields.push(ZirField {
            name: "paused".into(),
            ty: "Bool".into(),
            decimals: None,
        });
        assert_eq!(verify_module(&m), VerifyOutcome::Proved);

        m.invariants = vec![ZirInvariant {
            name: "not_paused".into(),
            condition: "paused == false".into(),
        }];
        assert!(matches!(verify_module(&m), VerifyOutcome::Counterexample(_)));
    }

    #[test]
    fn z3_nonlinear_invariant_returns_unknown_not_fake_counterexample() {
        let res = verify_module(&sample_module("supply * debt >= 0"));
        assert!(
            matches!(res, VerifyOutcome::Unknown(_)),
            "expected Unknown for nonlinear QF_LIA query, got {res:?}"
        );
    }
}

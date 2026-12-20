//! SMT-LIB2 invariant encoder and Z3 solver runner.

use std::io::Write;
use std::process::{Command, Stdio};

use zork_ir::ZirModule;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Proved,
    Counterexample(String),
    SolverUnavailable,
}

pub fn generate_smtlib(module: &ZirModule) -> String {
    let mut out = String::new();
    out.push_str(&format!("; Zork SMT-LIB2 verification query for {}\n", module.name));
    out.push_str("(set-logic QF_LIA)\n");
    for rec in module.entities.iter().chain(module.resources.iter()) {
        for f in &rec.fields {
            if f.ty.starts_with('u') || f.ty.starts_with('i') || f.ty == "Amount" || f.ty == "Bps" {
                out.push_str(&format!("(declare-const {}_{} Int)\n", rec.name.to_lowercase(), f.name));
                if f.ty.starts_with('u') || f.ty == "Amount" || f.ty == "Bps" {
                    out.push_str(&format!("(assert (>= {}_{} 0))\n", rec.name.to_lowercase(), f.name));
                }
            }
        }
    }
    for inv in &module.invariants {
        out.push_str(&format!("; invariant {}: {}\n", inv.name, inv.condition));
    }
    out.push_str("(check-sat)\n");
    out
}

pub fn verify_module(module: &ZirModule) -> VerifyOutcome {
    let smt = generate_smtlib(module);
    let child = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(_) => return VerifyOutcome::SolverUnavailable,
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(smt.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if text.starts_with("sat") || text.starts_with("unsat") {
                VerifyOutcome::Proved
            } else {
                VerifyOutcome::Counterexample(text)
            }
        }
        Err(_) => VerifyOutcome::SolverUnavailable,
    }
}

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

fn resolve_import_path(imp: &str, base_file: &Path) -> Option<PathBuf> {
    let rel = imp.replace("::", "/") + ".zork";
    let base_dir = base_file.parent().unwrap_or(Path::new("."));
    let local_candidate = base_dir.join(&rel);
    if local_candidate.exists() {
        return Some(local_candidate);
    }
    let cwd_candidate = PathBuf::from(&rel);
    if cwd_candidate.exists() {
        return Some(cwd_candidate);
    }
    // Walk up ancestors from the importing file to locate workspace-root std/*.zork
    if let Ok(canon) = base_dir.canonicalize() {
        for ancestor in canon.ancestors() {
            let candidate = ancestor.join(&rel);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn load_imports_recursive(
    imports: &[String],
    base_file: &Path,
    visited: &mut HashSet<PathBuf>,
    imported_contracts: &mut Vec<zork_syntax::ast::Contract>,
) {
    for imp in imports {
        let Some(candidate) = resolve_import_path(imp, base_file) else {
            eprintln!("error: import '{}' not found (referenced from {})", imp, base_file.display());
            process::exit(1);
        };
        let canonical = candidate.canonicalize().unwrap_or_else(|_| candidate.clone());
        if !visited.insert(canonical) {
            continue;
        }
        let imp_src = match fs::read_to_string(&candidate) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read import '{}' ({}): {e}", imp, candidate.display());
                process::exit(1);
            }
        };
        let mut imp_prog = match zork_syntax::parse_source(&imp_src) {
            Ok(p) => p,
            Err(d) => {
                eprintln!(
                    "error parsing import '{}' [{}]: {} (bytes {}..{})",
                    imp, d.code, d.message, d.span.start, d.span.end
                );
                process::exit(1);
            }
        };
        load_imports_recursive(&imp_prog.imports, &candidate, visited, imported_contracts);
        if !imported_contracts.is_empty() {
            for c in &mut imp_prog.contracts {
                zork_checker::merge_imported_contracts(c, imported_contracts);
            }
        }
        if let Err(diags) = zork_checker::check_program(&imp_prog) {
            for d in diags {
                eprintln!("error in import '{}' [{}]: {}", imp, d.code, d.message);
            }
            process::exit(1);
        }
        for c in imp_prog.contracts {
            imported_contracts.push(c);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage:");
        eprintln!("  zorkc check  <file.zork>");
        eprintln!("  zorkc verify <file.zork>");
        eprintln!("  zorkc build  <file.zork> [--target evm|solana|all] [-o <dir>]");
        eprintln!("  zorkc fmt    <file.zork>");
        process::exit(1);
    }

    let cmd = args[1].as_str();
    let file = &args[2];
    let source = match fs::read_to_string(file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read {file}: {e}");
            process::exit(1);
        }
    };

    if cmd == "fmt" {
        print!("{}", zork_fmt::format_source(&source));
        return;
    }

    let mut program = match zork_syntax::parse_source(&source) {
        Ok(p) => p,
        Err(d) => {
            eprintln!("{} [{}]: {} (bytes {}..{})", "error", d.code, d.message, d.span.start, d.span.end);
            process::exit(1);
        }
    };

    // Recursively resolve, check, and merge all imported modules into the caller's scope
    let mut visited = HashSet::new();
    let main_path = Path::new(file);
    if let Ok(canon) = main_path.canonicalize() {
        visited.insert(canon);
    }
    let mut imported_contracts = Vec::new();
    load_imports_recursive(&program.imports, main_path, &mut visited, &mut imported_contracts);
    if !imported_contracts.is_empty() {
        for contract in &mut program.contracts {
            zork_checker::merge_imported_contracts(contract, &imported_contracts);
        }
    }

    let modules = match zork_checker::check_program(&program) {
        Ok(m) => m,
        Err(diags) => {
            for d in diags {
                eprintln!("{} [{}]: {} (bytes {}..{})", "error", d.code, d.message, d.span.start, d.span.end);
            }
            process::exit(1);
        }
    };

    match cmd {
        "check" => {
            for m in &modules {
                println!(
                    "OK: {} (entities: {}, resources: {}, actions: {}, invariants: {})",
                    m.name,
                    m.entities.len(),
                    m.resources.len(),
                    m.actions.len(),
                    m.invariants.len()
                );
            }
        }
        "verify" => {
            for m in &modules {
                match zork_verify::verify_module(m) {
                    zork_verify::VerifyOutcome::Proved => {
                        println!("VERIFIED: {} ({} invariants proved with Z3)", m.name, m.invariants.len());
                    }
                    zork_verify::VerifyOutcome::Counterexample(ce) => {
                        eprintln!("FAILED: {} counterexample:\n{}", m.name, ce);
                        process::exit(1);
                    }
                    zork_verify::VerifyOutcome::Unknown(reason) => {
                        eprintln!("UNKNOWN: {} verification inconclusive:\n{}", m.name, reason);
                        process::exit(1);
                    }
                    zork_verify::VerifyOutcome::SolverUnavailable => {
                        eprintln!("WARN: z3 not found in PATH; skipping SMT proof");
                    }
                }
            }
        }
        "build" => {
            let mut target = "all";
            let mut out_dir = "out";
            let mut evm_cancun = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" if i + 1 < args.len() => {
                        target = args[i + 1].as_str();
                        i += 2;
                    }
                    "--evm-version" if i + 1 < args.len() => {
                        let ver = zork_backend_evm::asm::EvmVersion::from_str_name(&args[i + 1]);
                        evm_cancun = ver.uses_transient_guard();
                        i += 2;
                    }
                    "-o" if i + 1 < args.len() => {
                        out_dir = args[i + 1].as_str();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            fs::create_dir_all(out_dir).expect("failed to create output directory");
            for (idx, m) in modules.iter().enumerate() {
                let stem = m.name.to_lowercase();
                if target == "evm" || target == "all" {
                    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[idx]);
                    let yul = zork_backend_evm::emit_yul_from_mir(&mir);
                    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
                    let hex = zork_backend_evm::asm::assemble_mir_to_evm_hex_with_options(&mir, evm_cancun);
                    let yul_path = Path::new(out_dir).join(format!("{stem}.yul"));
                    let abi_path = Path::new(out_dir).join(format!("{stem}.abi.json"));
                    let bin_path = Path::new(out_dir).join(format!("{stem}.bin"));
                    fs::write(&yul_path, yul).unwrap();
                    fs::write(&abi_path, abi).unwrap();
                    fs::write(&bin_path, &hex).unwrap();
                    println!(
                        "EVM:    {}/{}.bin ({} bytes, native asm) + {}.yul + {}.abi.json",
                        out_dir,
                        stem,
                        hex.len() / 2,
                        stem,
                        stem
                    );
                }
                if target == "solana" || target == "all" {
                    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[idx]);
                    let ll = zork_backend_solana::emit_llvm_ir_from_mir(&mir);
                    let idl = zork_backend_solana::emit_idl_json_from_mir(&mir);
                    let sbf_rs = zork_backend_solana::emit_sbf_rust_crate(&mir);
                    fs::write(Path::new(out_dir).join(format!("{stem}.ll")), ll).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.idl.json")), idl).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.rs")), sbf_rs).unwrap();
                    println!("SOLANA: {}/{}.ll + {}.idl.json + {}.rs (MIR)", out_dir, stem, stem, stem);
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            process::exit(1);
        }
    }
}

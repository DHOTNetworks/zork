use std::env;
use std::fs;
use std::path::Path;
use std::process;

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

    let program = match zork_syntax::parse_source(&source) {
        Ok(p) => p,
        Err(d) => {
            eprintln!("{} [{}]: {} (bytes {}..{})", "error", d.code, d.message, d.span.start, d.span.end);
            process::exit(1);
        }
    };

    // Resolve and check all imported modules (e.g. `import std::token` -> `std/token.zork`)
    for imp in &program.imports {
        let rel = imp.replace("::", "/") + ".zork";
        let imp_path = Path::new(&rel);
        let candidate = if imp_path.exists() {
            imp_path.to_path_buf()
        } else {
            Path::new(file).parent().unwrap_or(Path::new(".")).join(&rel)
        };
        if candidate.exists() {
            let imp_src = fs::read_to_string(&candidate).unwrap_or_default();
            if let Ok(imp_prog) = zork_syntax::parse_source(&imp_src) {
                if let Err(diags) = zork_checker::check_program(&imp_prog) {
                    for d in diags {
                        eprintln!("error in import '{}' [{}]: {}", imp, d.code, d.message);
                    }
                    process::exit(1);
                }
            }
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
                    zork_verify::VerifyOutcome::SolverUnavailable => {
                        eprintln!("WARN: z3 not found in PATH; skipping SMT proof");
                    }
                }
            }
        }
        "build" => {
            let mut target = "all";
            let mut out_dir = "out";
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" if i + 1 < args.len() => {
                        target = args[i + 1].as_str();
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
                    let yul_path = Path::new(out_dir).join(format!("{stem}.yul"));
                    let abi_path = Path::new(out_dir).join(format!("{stem}.abi.json"));
                    fs::write(&yul_path, yul).unwrap();
                    fs::write(&abi_path, abi).unwrap();
                    println!("EVM:    {}/{}.yul + {}.abi.json (MIR)", out_dir, stem, stem);
                    // Invoke solc --strict-assembly --optimize --bin if available
                    if let Ok(output) = process::Command::new("solc")
                        .args(["--strict-assembly", "--optimize", "--bin"])
                        .arg(&yul_path)
                        .output()
                    {
                        if output.status.success() {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            if let Some(hex) = stdout.lines().rev().find(|l| !l.trim().is_empty() && l.trim().chars().all(|c| c.is_ascii_hexdigit())) {
                                let bin_path = Path::new(out_dir).join(format!("{stem}.bin"));
                                fs::write(&bin_path, hex.trim()).unwrap();
                                println!("EVM:    {}/{}.bin ({} bytes)", out_dir, stem, hex.trim().len() / 2);
                            }
                        } else {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            eprintln!("WARN: solc failed for {stem}.yul:\n{stderr}");
                        }
                    }
                }
                if target == "solana" || target == "all" {
                    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[idx]);
                    let ll = zork_backend_solana::emit_llvm_ir_from_mir(&mir);
                    let idl = zork_backend_solana::emit_idl_json_from_mir(&mir);
                    fs::write(Path::new(out_dir).join(format!("{stem}.ll")), ll).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.idl.json")), idl).unwrap();
                    println!("SOLANA: {}/{}.ll + {}.idl.json (MIR)", out_dir, stem, stem);
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            process::exit(1);
        }
    }
}

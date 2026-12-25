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

fn print_usage() {
    eprintln!("Usage:");
    eprintln!("  zorkc check  <file.zork> [--warn-zero-transfer]");
    eprintln!("  zorkc verify <file.zork>");
    eprintln!(
        "  zorkc build  <file.zork> [--target evm|solana|all] [--evm-version shanghai|cancun|osaka] [--emit-sbf] [--warn-zero-transfer] [-o <dir>]"
    );
    eprintln!("  zorkc fmt    <file.zork>");
}

#[derive(Debug, PartialEq, Eq)]
struct BuildOptions<'a> {
    target: &'a str,
    out_dir: &'a str,
    evm_cancun: bool,
    emit_sbf: bool,
    warn_zero_transfer: bool,
}

fn parse_check_args(args: &[String]) -> Result<bool, String> {
    let mut warn_zero_transfer = false;
    for arg in args {
        match arg.as_str() {
            "--warn-zero-transfer" => warn_zero_transfer = true,
            other => {
                return Err(format!("unexpected argument '{other}' for 'zorkc check'"));
            }
        }
    }
    Ok(warn_zero_transfer)
}

fn parse_build_args(args: &[String]) -> Result<BuildOptions<'_>, String> {
    let mut target = "all";
    let mut out_dir = "out";
    let mut evm_cancun = false;
    let mut emit_sbf = false;
    let mut warn_zero_transfer = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for '--target' (expected evm|solana|all)".to_string());
                };
                match val.as_str() {
                    "evm" | "solana" | "all" => target = val.as_str(),
                    other => {
                        return Err(format!(
                            "invalid --target '{other}' (expected evm, solana, or all)"
                        ));
                    }
                }
                i += 2;
            }
            "--evm-version" => {
                let Some(val) = args.get(i + 1) else {
                    return Err(
                        "missing value for '--evm-version' (expected shanghai|cancun|osaka)"
                            .to_string(),
                    );
                };
                let lower = val.to_ascii_lowercase();
                if !matches!(lower.as_str(), "shanghai" | "cancun" | "osaka") {
                    return Err(format!(
                        "invalid --evm-version '{val}' (expected shanghai, cancun, or osaka)"
                    ));
                }
                let ver = zork_backend_evm::asm::EvmVersion::from_str_name(&lower);
                evm_cancun = ver.uses_transient_guard();
                i += 2;
            }
            "-o" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("missing value for '-o' (expected output directory)".to_string());
                };
                out_dir = val.as_str();
                i += 2;
            }
            "--emit-sbf" => {
                emit_sbf = true;
                i += 1;
            }
            "--warn-zero-transfer" => {
                warn_zero_transfer = true;
                i += 1;
            }
            other => {
                return Err(format!("unknown option '{other}' for 'zorkc build'"));
            }
        }
    }
    if emit_sbf && target == "evm" {
        return Err("--emit-sbf requires --target solana or --target all".to_string());
    }
    Ok(BuildOptions {
        target,
        out_dir,
        evm_cancun,
        emit_sbf,
        warn_zero_transfer,
    })
}

fn find_sbf_tool(tool_name: &str) -> Option<PathBuf> {
    if let Some(home) = env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        let preferred = home_path
            .join(".cache/solana/v1.57/platform-tools/llvm/bin")
            .join(tool_name);
        if preferred.is_file() {
            return Some(preferred);
        }
        let solana_cache = home_path.join(".cache/solana");
        if let Ok(entries) = fs::read_dir(&solana_cache) {
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|ent| ent.path()))
                .map(|p| p.join("platform-tools/llvm/bin").join(tool_name))
                .filter(|p| p.is_file())
                .collect();
            candidates.sort();
            if let Some(found) = candidates.pop() {
                return Some(found);
            }
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(tool_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn compile_sbf_so(ll_path: &Path, so_path: &Path) -> Result<(), String> {
    let llc = find_sbf_tool("llc").ok_or_else(|| {
        "SBF 'llc' not found (install Solana platform-tools in ~/.cache/solana/)".to_string()
    })?;
    let lld = find_sbf_tool("ld.lld").ok_or_else(|| {
        "SBF 'ld.lld' not found (install Solana platform-tools in ~/.cache/solana/)".to_string()
    })?;

    let stem = ll_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("contract");
    let obj_path = env::temp_dir().join(format!("zorkc_{}_{}.o", stem, process::id()));
    let ld_path = env::temp_dir().join(format!("zorkc_{}_{}_sbfv3.ld", stem, process::id()));
    let sbfv3_ld = r#"PHDRS {
  rodata PT_LOAD FLAGS(4);
  text   PT_LOAD FLAGS(1);
}
SECTIONS {
  . = 0x000000000;
  .rodata : { *(.rodata*) } :rodata
  . = 0x100000000;
  .text   : { *(.text*) } :text
  /DISCARD/ : { *(.dynamic) *(.comment) *(.eh_frame*) *(.note*) }
}
"#;
    fs::write(&ld_path, sbfv3_ld)
        .map_err(|e| format!("failed to write linker script {}: {e}", ld_path.display()))?;

    let llc_out = process::Command::new(&llc)
        .args(["-march=sbf", "-mcpu=v3", "-O2", "-filetype=obj"])
        .arg(ll_path)
        .arg("-o")
        .arg(&obj_path)
        .output()
        .map_err(|e| format!("failed to invoke {}: {e}", llc.display()))?;
    if !llc_out.status.success() {
        let _ = fs::remove_file(&obj_path);
        let _ = fs::remove_file(&ld_path);
        return Err(format!(
            "SBF llc failed:\n{}",
            String::from_utf8_lossy(&llc_out.stderr)
        ));
    }

    let lld_out = process::Command::new(&lld)
        .args(["-z", "notext", "-shared", "-Bsymbolic", "-T"])
        .arg(&ld_path)
        .args(["-e", "entrypoint"])
        .arg(&obj_path)
        .arg("-o")
        .arg(so_path)
        .output()
        .map_err(|e| format!("failed to invoke {}: {e}", lld.display()))?;
    let _ = fs::remove_file(&obj_path);
    let _ = fs::remove_file(&ld_path);
    if !lld_out.status.success() {
        return Err(format!(
            "SBF ld.lld failed:\n{}",
            String::from_utf8_lossy(&lld_out.stderr)
        ));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        print_usage();
        process::exit(1);
    }

    let cmd = args[1].as_str();
    if !matches!(cmd, "check" | "verify" | "build" | "fmt") {
        eprintln!("error: unknown command '{cmd}'");
        print_usage();
        process::exit(1);
    }

    // Allow `--warn-zero-transfer` before or after `<file.zork>` for `check` and `build`.
    let (file, rest_args, leading_warn_zero) =
        if matches!(cmd, "check" | "build") && args[2] == "--warn-zero-transfer" {
            let Some(f) = args.get(3) else {
                print_usage();
                process::exit(1);
            };
            (f, &args[4..], true)
        } else {
            (&args[2], &args[3..], false)
        };

    let (build_opts, warn_zero_transfer) = match cmd {
        "build" => match parse_build_args(rest_args) {
            Ok(mut opts) => {
                if leading_warn_zero {
                    opts.warn_zero_transfer = true;
                }
                let warn = opts.warn_zero_transfer;
                (Some(opts), warn)
            }
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        },
        "check" => match parse_check_args(rest_args) {
            Ok(warn) => (None, leading_warn_zero || warn),
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        },
        _ => {
            if !rest_args.is_empty() {
                eprintln!(
                    "error: unexpected argument '{}' for 'zorkc {cmd}'",
                    rest_args[0]
                );
                process::exit(1);
            }
            (None, false)
        }
    };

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
            eprintln!("error [{}]: {} (bytes {}..{})", d.code, d.message, d.span.start, d.span.end);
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

    let modules_with_meta = match zork_checker::check_program_with_meta(&program) {
        Ok(m) => m,
        Err(diags) => {
            for d in diags {
                eprintln!("error [{}]: {} (bytes {}..{})", d.code, d.message, d.span.start, d.span.end);
            }
            process::exit(1);
        }
    };
    if warn_zero_transfer {
        for w in zork_checker::check_zero_transfer_warnings(&program) {
            eprintln!("warning [{}]: {} (bytes {}..{})", w.code, w.message, w.span.start, w.span.end);
        }
    }
    let modules: Vec<_> = modules_with_meta.iter().map(|(m, _)| m).collect();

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
            for (m, meta) in &modules_with_meta {
                match zork_verify::verify_module_with_meta(m, meta) {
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
            let opts = build_opts.expect("build options parsed");
            let target = opts.target;
            let out_dir = opts.out_dir;
            let evm_cancun = opts.evm_cancun;
            let emit_sbf = opts.emit_sbf;
            if let Err(e) = fs::create_dir_all(out_dir) {
                eprintln!("error: failed to create output directory '{out_dir}': {e}");
                process::exit(1);
            }
            for (idx, m) in modules.iter().enumerate() {
                let stem = m.name.to_lowercase();
                if target == "evm" || target == "all" {
                    let mir = zork_checker::lower_mir::lower_contract_to_mir(&program.contracts[idx]);
                    let yul = zork_backend_evm::emit_yul_from_mir_with_options(&mir, evm_cancun);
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
                    let ll_path = Path::new(out_dir).join(format!("{stem}.ll"));
                    fs::write(&ll_path, ll).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.idl.json")), idl).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.rs")), sbf_rs).unwrap();
                    println!("SOLANA: {}/{}.ll + {}.idl.json + {}.rs (MIR)", out_dir, stem, stem, stem);
                    if emit_sbf {
                        let v3_ll = zork_backend_solana::emit_llvm_ir_sbf_v3_from_mir(&mir);
                        let v3_ll_path =
                            env::temp_dir().join(format!("zorkc_{}_{}_v3.ll", stem, process::id()));
                        fs::write(&v3_ll_path, v3_ll).unwrap();
                        let so_path = Path::new(out_dir).join(format!("{stem}.so"));
                        let res = compile_sbf_so(&v3_ll_path, &so_path);
                        let _ = fs::remove_file(&v3_ll_path);
                        if let Err(e) = res {
                            eprintln!("error: {e}");
                            process::exit(1);
                        }
                        println!("SOLANA: {}/{}.so (SBPF v3 ELF)", out_dir, stem);
                    }
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn parses_valid_build_flags() {
        assert_eq!(
            parse_build_args(&[]).unwrap(),
            BuildOptions {
                target: "all",
                out_dir: "out",
                evm_cancun: false,
                emit_sbf: false,
                warn_zero_transfer: false,
            }
        );
        assert_eq!(
            parse_build_args(&s(&["--target", "evm", "--evm-version", "cancun", "--warn-zero-transfer", "-o", "dist"]))
                .unwrap(),
            BuildOptions {
                target: "evm",
                out_dir: "dist",
                evm_cancun: true,
                emit_sbf: false,
                warn_zero_transfer: true,
            }
        );
        assert_eq!(
            parse_build_args(&s(&["--target", "solana", "--emit-sbf"])).unwrap(),
            BuildOptions {
                target: "solana",
                out_dir: "out",
                evm_cancun: false,
                emit_sbf: true,
                warn_zero_transfer: false,
            }
        );
        assert!(!parse_check_args(&[]).unwrap());
        assert!(parse_check_args(&s(&["--warn-zero-transfer"])).unwrap());
        assert!(parse_check_args(&s(&["--bogus"])).is_err());
        assert!(
            !parse_build_args(&s(&["--evm-version", "Shanghai"]))
                .unwrap()
                .evm_cancun
        );
        assert!(
            parse_build_args(&s(&["--evm-version", "osaka"]))
                .unwrap()
                .evm_cancun
        );
    }

    #[test]
    fn rejects_invalid_or_unknown_build_flags() {
        assert!(parse_build_args(&s(&["--target", "wasm"])).is_err());
        assert!(parse_build_args(&s(&["--target"])).is_err());
        assert!(parse_build_args(&s(&["--evm-version", "london"])).is_err());
        assert!(parse_build_args(&s(&["--evm-version"])).is_err());
        assert!(parse_build_args(&s(&["-o"])).is_err());
        assert!(parse_build_args(&s(&["--unknown-flag"])).is_err());
        assert!(parse_build_args(&s(&["extra-positional"])).is_err());
        assert!(parse_build_args(&s(&["--target", "evm", "--emit-sbf"])).is_err());
    }
}

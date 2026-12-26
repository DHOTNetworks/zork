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
    eprintln!("  zorkc init   <name>");
    eprintln!("  zorkc check  <file.zork> [--warn-zero-transfer]");
    eprintln!("  zorkc verify <file.zork>");
    eprintln!(
        "  zorkc build  <file.zork> [--target evm|solana|all] [--evm-version shanghai|cancun|osaka] [--emit-sbf] [--warn-zero-transfer] [-o <dir>]"
    );
    eprintln!("  zorkc fmt    <file.zork>");
}

fn project_contract_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw);
    let mut out = String::new();
    for part in base.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            if out.is_empty() && first.is_ascii_digit() {
                out.push('C');
            }
            out.push(first.to_ascii_uppercase());
            for c in chars {
                out.push(c);
            }
        }
    }
    if out.is_empty() {
        "Starter".to_string()
    } else {
        out
    }
}

const EMBEDDED_STD_MATH: &str = r#"contract StdMath
  version 2

  entity MathState
    result: u128 = 0

  event MathComputed(op: String, result: u128)

  invariant result_non_negative
    mathstate.result >= 0

  helper apply_bps(amount: u128, bps: u128) -> u128
    return (amount * bps) / 10000

  action checked_add(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    does
      let r = a + b
      state.result = r
      return r
    emits MathComputed("add", r)

  action checked_sub(state: mut MathState, a: u128, b: u128) -> u128
    by anyone
    requires a >= b
    does
      let r = a - b
      state.result = r
      return r
    emits MathComputed("sub", r)
"#;

const EMBEDDED_STD_TOKEN: &str = r#"contract StdToken
  version 1

  resource TokenBalance
    owner: Address
    amount: Amount<u128, decimals: 6>

  entity Supply
    authority: Address
    total: Amount<u128, decimals: 6> = 0

  event Minted(to: Address, amount: Amount<u128, decimals: 6>)
  event Transferred(from: Address, to: Address, amount: Amount<u128, decimals: 6>)

  action mint(supply: mut Supply, recipient: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by supply.authority
    requires amount > 0
    does
      let next_total = supply.total + amount
      supply.total = next_total
      mint amount to recipient
    emits Minted(recipient.owner, amount)

  action transfer(sender: mut TokenBalance, recipient: mut TokenBalance, amount: Amount<u128, decimals: 6>)
    by sender.owner
    requires amount > 0
    requires sender.amount >= amount
    does
      transfer amount from sender to recipient
    emits Transferred(sender.owner, recipient.owner, amount)
"#;

const EMBEDDED_STD_ERC20: &str = r#"contract StdErc20
  version 1

  singleton entity TokenConfig
    owner: Address
    total_supply: u256 = 0

  singleton entity TokenLedger
    balances: Dict<Address, u256>
    allowances: Dict<Address, Dict<Address, u256>>

  event Transfer(from: indexed Address, to: indexed Address, value: u256)
  event Approval(owner: indexed Address, spender: indexed Address, value: u256)

  invariant supply_non_negative
    cfg.total_supply >= 0

  init(cfg: mut TokenConfig, owner_addr: Address)
    requires owner_addr != 0
    does
      cfg.owner = owner_addr
      cfg.total_supply = 0

  view name() -> String
    return "Zork Token"

  view symbol() -> String
    return "ZORK"

  view decimals() -> u8
    return 18

  view totalSupply(cfg: TokenConfig) -> u256
    return cfg.total_supply

  view balanceOf(ledger: TokenLedger, account: Address) -> u256
    return ledger.balances[account]

  view allowance(ledger: TokenLedger, owner_addr: Address, spender: Address) -> u256
    return ledger.allowances[owner_addr][spender]

  action transfer(ledger: mut TokenLedger, recipient: Address, amount: u256) -> Bool
    by caller
    requires recipient != 0
    requires ledger.balances[caller] >= amount
    does
      ledger.balances[caller] = ledger.balances[caller] - amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    emits Transfer(caller, recipient, amount)

  action approve(ledger: mut TokenLedger, spender: Address, amount: u256) -> Bool
    by caller
    requires spender != 0
    does
      ledger.allowances[caller][spender] = amount
      return true
    emits Approval(caller, spender, amount)

  action transferFrom(ledger: mut TokenLedger, sender: Address, recipient: Address, amount: u256) -> Bool
    by caller
    requires sender != 0
    requires recipient != 0
    requires ledger.allowances[sender][caller] >= amount
    requires ledger.balances[sender] >= amount
    does
      ledger.allowances[sender][caller] = ledger.allowances[sender][caller] - amount
      ledger.balances[sender] = ledger.balances[sender] - amount
      ledger.balances[recipient] = ledger.balances[recipient] + amount
      return true
    emits Transfer(sender, recipient, amount)
"#;

const EMBEDDED_STD_SOLANA: &str = r#"contract StdSolana
  version 1

  action system_create_account(lamports: u64, space: u64, owner_idx: u64)
    by owner
    requires space > 0
    does
      call system_create_account(lamports, space, owner_idx)

  action spl_initialize_mint(decimals: u64)
    by owner
    requires decimals <= 18
    does
      call spl_initialize_mint(decimals)

  action spl_mint_to(amount: u64)
    by owner
    requires amount > 0
    does
      call spl_mint_to(amount)

  action spl_transfer(amount: u64)
    by owner
    requires amount > 0
    does
      call spl_transfer(amount)

  action spl_burn(amount: u64)
    by owner
    requires amount > 0
    does
      call spl_burn(amount)

  action require_owner(acct_idx: u64, prog_idx: u64)
    by owner
    does
      call require_owner(acct_idx, prog_idx)
"#;

fn init_project(target_dir: &Path, name: &str) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("project name cannot be empty".to_string());
    }
    if target_dir.exists() {
        let mut entries = fs::read_dir(target_dir)
            .map_err(|e| format!("failed to inspect {}: {e}", target_dir.display()))?;
        if entries.next().is_some() {
            return Err(format!(
                "directory '{}' already exists and is not empty",
                target_dir.display()
            ));
        }
    }

    let std_dir = target_dir.join("std");
    let wf_dir = target_dir.join(".github").join("workflows");
    fs::create_dir_all(&std_dir)
        .map_err(|e| format!("failed to create {}: {e}", std_dir.display()))?;
    fs::create_dir_all(&wf_dir)
        .map_err(|e| format!("failed to create {}: {e}", wf_dir.display()))?;

    let contract_name = project_contract_name(name);
    let contract_src = format!(
        r#"import std::math

contract {contract_name}
  version 1

  singleton entity CounterState
    owner: Address
    count: u128 = 0

  event Incremented(by: indexed Address, new_count: u128)

  invariant count_non_negative
    state.count >= 0

  init(state: mut CounterState, owner_addr: Address)
    requires owner_addr != 0
    does
      state.owner = owner_addr
      state.count = 0

  view current(state: CounterState) -> u128
    return state.count

  action increment(state: mut CounterState, delta: u128) -> u128
    by caller
    requires delta > 0
    does
      let next = state.count + delta
      state.count = next
      return next
    emits Incremented(caller, next)
"#
    );

    let ci_yml = r#"name: Zork CI

on:
  push:
  pull_request:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - name: Install zorkc
        run: cargo install zorkc
      - name: Check contract
        run: zorkc check contract.zork
      - name: Build EVM & Solana targets
        run: zorkc build contract.zork --target all -o out
"#;

    let gitignore = "out/\n*.so\n*.o\n.DS_Store\n";

    let readme = format!(
        r#"# {name}

Smart contract project scaffolded with `zorkc init {name}`.

## Quick Start

```bash
# Static type & Web3 safety checks
zorkc check contract.zork

# Formal verification (requires Z3 in PATH)
zorkc verify contract.zork

# Build for EVM and Solana
zorkc build contract.zork --target all -o out
```

## Included Stdlib Modules (`std/`)

- `std/math.zork` — checked arithmetic & BPS helper
- `std/token.zork` — linear resource token primitives
- `std/erc20.zork` — MetaMask-ready EIP-20 (`singleton entity`, `indexed` events)
- `std/solana.zork` — typed wrappers for Solana CPI intrinsics
"#
    );

    let files: &[(&Path, &str)] = &[
        (&target_dir.join("contract.zork"), &contract_src),
        (&std_dir.join("math.zork"), EMBEDDED_STD_MATH),
        (&std_dir.join("token.zork"), EMBEDDED_STD_TOKEN),
        (&std_dir.join("erc20.zork"), EMBEDDED_STD_ERC20),
        (&std_dir.join("solana.zork"), EMBEDDED_STD_SOLANA),
        (&wf_dir.join("ci.yml"), ci_yml),
        (&target_dir.join(".gitignore"), gitignore),
        (&target_dir.join("README.md"), &readme),
    ];
    for (path, content) in files {
        fs::write(path, content)
            .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(())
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
                let Some(ver) = zork_backend_evm::asm::EvmVersion::from_str_name(val) else {
                    return Err(format!(
                        "invalid --evm-version '{val}' (expected shanghai, cancun, or osaka)"
                    ));
                };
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
    if cmd == "init" {
        if args.len() != 3 {
            eprintln!("error: expected exactly one project name for 'zorkc init <name>'");
            print_usage();
            process::exit(1);
        }
        let name = &args[2];
        let target_dir = PathBuf::from(name);
        if let Err(err) = init_project(&target_dir, name) {
            eprintln!("error: {err}");
            process::exit(1);
        }
        println!("Initialized Zork project '{}' in {}/", project_contract_name(name), name);
        println!("  contract.zork");
        println!("  std/{{math,token,erc20,solana}}.zork");
        println!("  .github/workflows/ci.yml");
        println!("  .gitignore");
        println!("  README.md");
        return;
    }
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
            let mirs: Vec<_> = program
                .contracts
                .iter()
                .map(zork_checker::lower_mir::lower_contract_to_mir)
                .collect();
            // Pre-validate every contract for Solana before creating output dir or writing any
            // artifact so `--target all` fails atomically without leaving partial EVM files.
            if target == "solana" || target == "all" {
                for mir in &mirs {
                    if let Err(e) = zork_backend_solana::validate_solana_mir(mir) {
                        eprintln!("error: {e}");
                        process::exit(1);
                    }
                }
            }
            if let Err(e) = fs::create_dir_all(out_dir) {
                eprintln!("error: failed to create output directory '{out_dir}': {e}");
                process::exit(1);
            }
            for (idx, m) in modules.iter().enumerate() {
                let stem = m.name.to_lowercase();
                let mir = &mirs[idx];
                if target == "evm" || target == "all" {
                    let yul = zork_backend_evm::emit_yul_from_mir_with_options(mir, evm_cancun);
                    let abi = zork_backend_evm::emit_abi_json_from_mir(mir);
                    let hex = zork_backend_evm::asm::assemble_mir_to_evm_hex_with_options(mir, evm_cancun);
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
                    let ll = zork_backend_solana::emit_llvm_ir_from_mir(mir);
                    let idl = zork_backend_solana::emit_idl_json_from_mir(mir);
                    let sbf_rs = zork_backend_solana::emit_sbf_rust_crate(mir);
                    let ll_path = Path::new(out_dir).join(format!("{stem}.ll"));
                    fs::write(&ll_path, ll).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.idl.json")), idl).unwrap();
                    fs::write(Path::new(out_dir).join(format!("{stem}.rs")), sbf_rs).unwrap();
                    println!("SOLANA: {}/{}.ll + {}.idl.json + {}.rs (MIR)", out_dir, stem, stem, stem);
                    if emit_sbf {
                        let v3_ll = zork_backend_solana::emit_llvm_ir_sbf_v3_from_mir(mir);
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

    #[test]
    fn init_scaffolds_valid_project() {
        assert_eq!(project_contract_name("my-token"), "MyToken");
        assert_eq!(project_contract_name("hello_world"), "HelloWorld");
        assert_eq!(project_contract_name("123app"), "C123app");
        assert_eq!(project_contract_name("///"), "Starter");

        let tmp = env::temp_dir().join(format!("zorkc_init_test_{}", process::id()));
        let _ = fs::remove_dir_all(&tmp);

        init_project(&tmp, "demo-counter").expect("init_project should succeed");
        assert!(tmp.join("contract.zork").is_file());
        assert!(tmp.join("std/math.zork").is_file());
        assert!(tmp.join("std/token.zork").is_file());
        assert!(tmp.join("std/erc20.zork").is_file());
        assert!(tmp.join("std/solana.zork").is_file());
        assert!(tmp.join(".github/workflows/ci.yml").is_file());
        assert!(tmp.join(".gitignore").is_file());
        assert!(tmp.join("README.md").is_file());

        // Second init into non-empty directory must fail
        assert!(init_project(&tmp, "demo-counter").is_err());

        // Generated contract.zork must pass parse, check, and EVM native build
        let contract_path = tmp.join("contract.zork");
        let src = fs::read_to_string(&contract_path).unwrap();
        let mut prog = zork_syntax::parse_source(&src).expect("parse scaffolded contract");
        let mut visited = HashSet::new();
        visited.insert(contract_path.canonicalize().unwrap());
        let mut imported = Vec::new();
        load_imports_recursive(&prog.imports, &contract_path, &mut visited, &mut imported);
        for c in &mut prog.contracts {
            zork_checker::merge_imported_contracts(c, &imported);
        }
        zork_checker::check_program_with_meta(&prog).expect("check scaffolded contract");
        let mir = zork_checker::lower_mir::lower_contract_to_mir(&prog.contracts[0]);
        let hex = zork_backend_evm::asm::assemble_mir_to_evm_hex(&mir);
        assert!(!hex.is_empty(), "scaffolded contract should compile to EVM bytecode");

        let _ = fs::remove_dir_all(&tmp);
    }
}

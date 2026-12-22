//! WebAssembly entrypoint for the Zork browser IDE (GitHub Pages).
//!
//! Compiles `.zork` source entirely client-side with zero backend or `solc`:
//! source -> zork-syntax -> zork-checker -> MirModule -> EVM .bin/.yul/.abi.json + Solana .ll/.idl.json

use wasm_bindgen::prelude::*;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn offset_to_line_col(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in text.char_indices() {
        if i >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

#[wasm_bindgen]
pub fn compile_zork(source: &str, cancun: bool) -> String {
    let program = match zork_syntax::parse_source(source) {
        Ok(p) => p,
        Err(d) => {
            let (line, col) = offset_to_line_col(source, d.span.start);
            return format!(
                r#"{{"ok":false,"diagnostics":[{{"severity":"error","code":{},"message":{},"line":{},"col":{}}}]}}"#,
                json_escape(d.code),
                json_escape(&d.message),
                line,
                col
            );
        }
    };

    if let Err(diags) = zork_checker::check_program(&program) {
        let items: Vec<String> = diags
            .iter()
            .map(|d| {
                let (line, col) = offset_to_line_col(source, d.span.start);
                format!(
                    r#"{{"severity":"error","code":{},"message":{},"line":{},"col":{}}}"#,
                    json_escape(d.code),
                    json_escape(&d.message),
                    line,
                    col
                )
            })
            .collect();
        return format!(r#"{{"ok":false,"diagnostics":[{}]}}"#, items.join(","));
    }

    let Some(contract) = program.contracts.first() else {
        return r#"{"ok":false,"diagnostics":[{"severity":"error","code":"E0100","message":"no contract declaration found","line":1,"col":1}]}"#.to_string();
    };

    let mir = zork_checker::lower_mir::lower_contract_to_mir(contract);
    let bin = zork_backend_evm::asm::assemble_mir_to_evm_hex_with_options(&mir, cancun);
    let abi = zork_backend_evm::emit_abi_json_from_mir(&mir);
    let yul = zork_backend_evm::emit_yul_from_mir_with_options(&mir, cancun);
    let sol_ll = zork_backend_solana::emit_llvm_ir_from_mir(&mir);
    let sol_idl = zork_backend_solana::emit_idl_json_from_mir(&mir);

    format!(
        r#"{{"ok":true,"name":{},"bytes":{},"cancun":{},"diagnostics":[],"bin":{},"abi":{},"yul":{},"solana_ll":{},"solana_idl":{}}}"#,
        json_escape(&mir.name),
        bin.len() / 2,
        cancun,
        json_escape(&bin),
        json_escape(&abi),
        json_escape(&yul),
        json_escape(&sol_ll),
        json_escape(&sol_idl)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_handles_control_characters() {
        let s = "a\"b\\c\nd\re\tf\x00g\x08h\x1bi\x1fj";
        let esc = json_escape(s);
        assert_eq!(
            esc,
            "\"a\\\"b\\\\c\\nd\\re\\tf\\u0000g\\u0008h\\u001bi\\u001fj\""
        );
    }

    #[test]
    fn compile_zork_passes_cancun_option_to_yul_and_asm() {
        let src = r#"contract Counter
  entity State
    count: u64
  action inc(s: mut State)
    by caller
    does
      s.count = s.count + 1
"#;
        let shanghai = compile_zork(src, false);
        assert!(shanghai.contains(r#""ok":true"#));
        assert!(shanghai.contains(r#""cancun":false"#));
        assert!(shanghai.contains("sload(0)") || shanghai.contains("sstore(0"));
        assert!(!shanghai.contains("tload(0)"));

        let cancun = compile_zork(src, true);
        assert!(cancun.contains(r#""ok":true"#));
        assert!(cancun.contains(r#""cancun":true"#));
        assert!(cancun.contains("tload(0)") && cancun.contains("tstore(0"));
    }

    #[test]
    fn compile_zork_reports_diagnostics_with_escaped_json() {
        let bad = "contract Bad\n  action ping()\n    does\n      return\n";
        let out = compile_zork(bad, false);
        assert!(out.contains(r#""ok":false"#));
        assert!(out.contains(r#""code":"E0201""#));
    }
}

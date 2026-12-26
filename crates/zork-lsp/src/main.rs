//! Zero-dependency Language Server Protocol (LSP) server for Zork (.zork).
//!
//! Supports over stdio JSON-RPC 2.0:
//! - Real-time diagnostics (`E0001`-`E0209`) on `didOpen`/`didChange`
//! - Autocomplete (`std::` imports, keywords, types, clauses) on `textDocument/completion`
//! - Hover docs for core Zork concepts on `textDocument/hover`

use std::collections::{HashMap, HashSet};
#[allow(unused_imports)]
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

pub fn offset_to_line_col(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let mut line = 0usize;
    let mut col = 0usize;
    for (i, ch) in text.char_indices() {
        if i >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    let raw = raw.strip_prefix("localhost").unwrap_or(raw);
    if raw.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(raw.len());
    let raw_bytes = raw.as_bytes();
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'%' && i + 2 < raw_bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&raw_bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    bytes.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        bytes.push(raw_bytes[i]);
        i += 1;
    }
    let decoded = String::from_utf8(bytes).ok()?;
    Some(PathBuf::from(decoded))
}

fn resolve_import_path(imp: &str, base_file: &Path) -> Option<PathBuf> {
    let rel = imp.replace("::", "/") + ".zork";
    let base_dir = base_file.parent().unwrap_or(Path::new("."));
    let local_candidate = base_dir.join(&rel);
    if local_candidate.is_file() {
        return Some(local_candidate);
    }
    // Walk up existing ancestors from the importing file to locate workspace-root std/*.zork
    let mut probe = Some(base_dir);
    while let Some(dir) = probe {
        if let Ok(canon) = dir.canonicalize() {
            for ancestor in canon.ancestors() {
                let candidate = ancestor.join(&rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            break;
        }
        probe = dir.parent();
    }
    None
}

fn load_imports_best_effort(
    imports: &[String],
    base_file: &Path,
    visited: &mut HashSet<PathBuf>,
    imported_contracts: &mut Vec<zork_syntax::ast::Contract>,
) {
    for imp in imports {
        let Some(candidate) = resolve_import_path(imp, base_file) else {
            continue;
        };
        let canonical = candidate.canonicalize().unwrap_or_else(|_| candidate.clone());
        if !visited.insert(canonical) {
            continue;
        }
        let Ok(imp_src) = std::fs::read_to_string(&candidate) else {
            continue;
        };
        let Ok(mut imp_prog) = zork_syntax::parse_source(&imp_src) else {
            continue;
        };
        load_imports_best_effort(&imp_prog.imports, &candidate, visited, imported_contracts);
        if !imported_contracts.is_empty() {
            for c in &mut imp_prog.contracts {
                zork_checker::merge_imported_contracts(c, imported_contracts);
            }
        }
        for c in imp_prog.contracts {
            imported_contracts.push(c);
        }
    }
}

pub fn analyze_source(text: &str) -> Vec<(String, String, usize, usize, usize, usize)> {
    analyze_source_with_uri(text, None)
}

pub fn analyze_source_with_uri(
    text: &str,
    uri: Option<&str>,
) -> Vec<(String, String, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    match zork_syntax::parse_source(text) {
        Err(d) => {
            let (sl, sc) = offset_to_line_col(text, d.span.start);
            let (el, ec) = offset_to_line_col(text, d.span.end.max(d.span.start + 1));
            out.push((d.code.to_string(), d.message, sl, sc, el, ec));
        }
        Ok(mut prog) => {
            if !prog.imports.is_empty() {
                if let Some(main_path) = uri.and_then(uri_to_path) {
                    let mut visited = HashSet::new();
                    if let Ok(canon) = main_path.canonicalize() {
                        visited.insert(canon);
                    }
                    let mut imported_contracts = Vec::new();
                    load_imports_best_effort(
                        &prog.imports,
                        &main_path,
                        &mut visited,
                        &mut imported_contracts,
                    );
                    if !imported_contracts.is_empty() {
                        for contract in &mut prog.contracts {
                            zork_checker::merge_imported_contracts(contract, &imported_contracts);
                        }
                    }
                }
            }
            if let Err(diags) = zork_checker::check_program(&prog) {
                for d in diags {
                    let (sl, sc) = offset_to_line_col(text, d.span.start);
                    let (el, ec) = offset_to_line_col(text, d.span.end.max(d.span.start + 1));
                    out.push((d.code.to_string(), d.message, sl, sc, el, ec));
                }
            }
        }
    }
    out
}

pub fn completions() -> &'static [(&'static str, &'static str)] {
    &[
        ("std::token", "Standard linear token module"),
        ("std::access", "Two-step ownership and Guardian pause"),
        ("std::dao", "Governance proposals, voting, and execution"),
        ("std::autopay", "Automated recurring subscriptions"),
        ("std::math", "Checked arithmetic and bps helpers"),
        ("std::escrow", "Two-party atomic escrow"),
        ("std::vesting", "Cliff + automated vesting schedule"),
        ("std::multisig", "M-of-N multisig approvals and execution"),
        ("contract", "Declare a Zork smart contract"),
        ("entity", "Declare shared on-chain state"),
        ("singleton", "Declare a contract-wide single-instance entity"),
        ("resource", "Declare linear Move-style value"),
        ("struct", "Declare a composite value struct"),
        ("enum", "Declare a tagged enumeration type"),
        ("const", "Declare a compile-time constant"),
        ("role", "Declare an access-control role alias"),
        ("error", "Declare a custom revert error"),
        ("event", "Declare an emitted on-chain event"),
        ("indexed", "Mark an event parameter as an indexed log topic (max 3)"),
        ("init", "Deploy-time constructor"),
        ("action", "State-changing entrypoint (requires `by`)"),
        ("payable", "Allow an `action` to accept non-zero ETH (`CALLVALUE`), exposed via `msg_value`"),
        ("automated", "Keeper-triggered schedule (`every ... when ...`)"),
        ("invariant", "Z3 SMT-verified contract property"),
        ("requires", "Precondition check that reverts if false"),
        ("ensures", "Formal postcondition checked by Z3"),
        ("emits", "Emit a declared contract event"),
        ("transfer", "Linearly transfer a resource between accounts/instances"),
        ("mint", "Create new linear resource supply"),
        ("burn", "Destroy linear resource supply"),
        ("create", "Instantiate a new entity or resource record"),
        ("destroy", "Explicitly consume and destroy a linear resource"),
        ("call", "Invoke an external contract or module action"),
        ("old", "Reference pre-action state inside `ensures`"),
        ("caller", "Authenticated transaction sender address"),
        ("owner", "Contract deployer/owner address"),
        ("timestamp", "Current block / slot Unix timestamp"),
        ("msg_value", "Attached native ETH value in wei (`CALLVALUE`) inside a `payable action`"),
        ("decimals", "Fixed-decimal precision specifier in `Amount<T, decimals: N>`"),
        ("Amount<u128, decimals: 6>", "Domain-safe fixed-decimal token amount"),
        ("List<Address>", "Dynamic list type"),
        ("Array<u128, 4>", "Fixed-length array type"),
        ("Map<Address, u128>", "Key-value mapping type"),
        ("Dict<Address, u128>", "Key-value dictionary type"),
        ("system_create_account", "Solana CPI helper: create an account via System Program"),
        ("spl_initialize_mint", "Solana CPI helper: initialize an SPL Token mint"),
        ("spl_mint_to", "Solana CPI helper: mint SPL tokens to an account"),
        ("spl_transfer", "Solana CPI helper: transfer SPL tokens via `sol_invoke_signed_c`"),
        ("spl_burn", "Solana CPI helper: burn SPL tokens from an account"),
        ("require_owner", "Solana CPI helper: assert account owner matches expected program ID"),
    ]
}

pub fn hover_doc(word: &str) -> Option<&'static str> {
    Some(match word {
        "entity" => "Shared on-chain record passed explicitly as `name: Type` or `name: mut Type`.",
        "singleton" => "Single-instance `entity` with a fixed storage layout (Solidity-style global contract state; duplicate params rejected by `E0220`).",
        "payable" => "Optional modifier before `action` allowing non-zero ETH (`CALLVALUE`). Non-payable actions revert on non-zero ETH by default.",
        "msg_value" => "Attached native ETH value in wei (`CALLVALUE` opcode on EVM; `u256`).",
        "resource" => "Linear Move-style value: cannot be double-destroyed (`E0203`) or self-transferred (`E0208`).",
        "struct" => "Composite data structure with named typed fields.",
        "enum" => "Discrete enumeration type lowered to integer discriminants.",
        "const" => "Compile-time constant value substituted into checker, verifier, and backends.",
        "role" => "Named authorization role used in `by <role>` clauses.",
        "error" => "Custom typed error declaration for explicit revert diagnostics.",
        "event" => "On-chain log event emitted by actions via `emits EventName(...)`.",
        "indexed" => "Marks an event parameter as an indexed log topic (at most 3 per event, enforced by `E0309`).",
        "by" => "Mandatory authorization clause (`by caller`, `by anyone`, `by owner`, or `by <expr>`). Checked by `E0201`.",
        "automated" => "Keeper-triggered automation (`automated every <interval> [when <cond>]`). Emits Chainlink `checkUpkeep`/`performUpkeep` on EVM.",
        "init" => "Deploy-time constructor. On EVM, decodes ABI-encoded args via `codecopy` and rejects `address(0)`.",
        "invariant" => "Formal contract property checked with Z3 via `zorkc verify`.",
        "requires" => "Runtime precondition guard; reverts the transaction if the condition evaluates to false.",
        "ensures" => "Formal postcondition verified across action paths by `zorkc verify`.",
        "emits" => "Emits a declared `event` with the provided arguments.",
        "transfer" => "Moves linear resource value from source to destination while checking balance and bit-width bounds.",
        "mint" => "Creates new resource amount (disallowed under `by anyone`, `E0209`).",
        "burn" => "Reduces resource amount safely (disallowed under `by anyone`, `E0209`).",
        "create" => "Constructs a new entity or resource record instance.",
        "destroy" => "Explicitly consumes and destroys a linear resource (checked against double-destroy `E0203`).",
        "call" => "Performs an external call; subject to CEI ordering analysis (`E0202`).",
        "old" => "Refers to the pre-state value of an expression inside an `ensures` postcondition.",
        "caller" => "Authenticated signer/sender address for the current transaction.",
        "owner" => "Contract owner/deployer address stored at initialization.",
        "timestamp" => "Current block timestamp on EVM (`TIMESTAMP`) or `Clock::unix_timestamp` on Solana.",
        "decimals" => "Fixed-decimal precision specifier used in `Amount<T, decimals: N>` (checked by `E0204`).",
        "Amount" => "Decimal-safe numeric type (`Amount<u128, decimals: N>`). Prevents mixing decimals (`E0204`).",
        "Dict" => "Key-value mapping type (`Dict<K, V>`, supports nested dicts like `Dict<Address, Dict<Address, u256>>`).",
        "view" => "Read-only query function; mutations and external calls are rejected (`E0206`).",
        "system_create_account" => "Built-in Solana CPI helper invoking System Program `CreateAccount` via `sol_invoke_signed_c`.",
        "spl_initialize_mint" => "Built-in Solana CPI helper invoking SPL Token `InitializeMint` via `sol_invoke_signed_c`.",
        "spl_mint_to" => "Built-in Solana CPI helper invoking SPL Token `MintTo` via `sol_invoke_signed_c`.",
        "spl_transfer" => "Built-in Solana CPI helper invoking SPL Token `Transfer` via `sol_invoke_signed_c`.",
        "spl_burn" => "Built-in Solana CPI helper invoking SPL Token `Burn` via `sol_invoke_signed_c`.",
        "require_owner" => "Built-in Solana CPI safety helper asserting an account's owner matches the expected program ID.",
        _ => return None,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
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
    out
}

fn parse_hex4(s: &str) -> Option<u16> {
    if s.len() < 4 || !s.is_ascii() {
        return None;
    }
    u16::from_str_radix(&s[..4], 16).ok()
}

fn extract_json_string(msg: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = msg.find(&pat)? + pat.len();
    let rest = msg[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut idx = 0;
    while idx < rest.len() {
        let ch = rest[idx..].chars().next()?;
        idx += ch.len_utf8();
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = rest[idx..].chars().next()?;
                idx += esc.len_utf8();
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\x08'),
                    'f' => out.push('\x0c'),
                    '/' => out.push('/'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'u' => {
                        if let Some(code1) = rest.get(idx..idx + 4).and_then(parse_hex4) {
                            idx += 4;
                            if (0xD800..=0xDBFF).contains(&code1) {
                                if rest[idx..].starts_with("\\u") {
                                    if let Some(code2) =
                                        rest.get(idx + 2..idx + 6).and_then(parse_hex4)
                                    {
                                        if (0xDC00..=0xDFFF).contains(&code2) {
                                            idx += 6;
                                            let cp = 0x10000
                                                + (((code1 as u32 - 0xD800) << 10)
                                                    | (code2 as u32 - 0xDC00));
                                            out.push(
                                                char::from_u32(cp)
                                                    .unwrap_or(char::REPLACEMENT_CHARACTER),
                                            );
                                            continue;
                                        }
                                    }
                                }
                                out.push(char::REPLACEMENT_CHARACTER);
                            } else if (0xDC00..=0xDFFF).contains(&code1) {
                                out.push(char::REPLACEMENT_CHARACTER);
                            } else {
                                out.push(
                                    char::from_u32(code1 as u32)
                                        .unwrap_or(char::REPLACEMENT_CHARACTER),
                                );
                            }
                        } else {
                            out.push_str("\\u");
                        }
                    }
                    other => out.push(other),
                }
            }
            c => out.push(c),
        }
    }
    None
}

fn extract_json_id(msg: &str) -> String {
    let pat = "\"id\"";
    let Some(pos) = msg.find(pat) else {
        return "null".to_string();
    };
    let rest = msg[pos + pat.len()..].trim_start();
    let Some(rest) = rest.strip_prefix(':') else {
        return "null".to_string();
    };
    let rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return format!("\"{}\"", &stripped[..end]);
        }
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    if end == 0 {
        "null".to_string()
    } else {
        rest[..end].to_string()
    }
}

fn extract_json_uint(msg: &str, key: &str) -> Option<usize> {
    let pat = format!("\"{key}\"");
    let start = msg.find(&pat)? + pat.len();
    let rest = msg[start..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        rest[..end].parse().ok()
    }
}

fn word_at(text: &str, line: usize, col: usize) -> Option<String> {
    let target_line = text.lines().nth(line)?;
    let chars: Vec<char> = target_line.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let idx = col.min(chars.len().saturating_sub(1));
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if !is_word(chars[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_word(chars[start - 1]) {
        start -= 1;
    }
    let mut end = idx;
    while end + 1 < chars.len() && is_word(chars[end + 1]) {
        end += 1;
    }
    Some(chars[start..=end].iter().collect())
}

fn build_diagnostics_notification(uri: &str, text: &str) -> String {
    let diags = analyze_source_with_uri(text, Some(uri));
    let items: Vec<String> = diags
        .into_iter()
        .map(|(code, msg, sl, sc, el, ec)| {
            format!(
                r#"{{"range":{{"start":{{"line":{sl},"character":{sc}}},"end":{{"line":{el},"character":{ec}}}}},"severity":1,"code":"{}","source":"zork-lsp","message":"{}"}}"#,
                json_escape(&code),
                json_escape(&msg)
            )
        })
        .collect();
    format!(
        r#"{{"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{{"uri":"{}","diagnostics":[{}]}}}}"#,
        json_escape(uri),
        items.join(",")
    )
}

pub fn handle_message(msg: &str, docs: &mut HashMap<String, String>) -> (Option<String>, bool) {
    let method = extract_json_string(msg, "method").unwrap_or_default();
    let id = extract_json_id(msg);
    match method.as_str() {
        "initialize" => {
            let resp = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"capabilities":{{"textDocumentSync":1,"hoverProvider":true,"completionProvider":{{"triggerCharacters":[":","."]}}}},"serverInfo":{{"name":"zork-lsp","version":"0.4.1"}}}}}}"#
            );
            (Some(resp), false)
        }
        "shutdown" => (Some(format!(r#"{{"jsonrpc":"2.0","id":{id},"result":null}}"#)), false),
        "exit" => (None, true),
        "textDocument/didOpen" | "textDocument/didChange" => {
            if let (Some(uri), Some(text)) = (
                extract_json_string(msg, "uri"),
                extract_json_string(msg, "text"),
            ) {
                docs.insert(uri.clone(), text.clone());
                (Some(build_diagnostics_notification(&uri, &text)), false)
            } else {
                (None, false)
            }
        }
        "textDocument/didClose" => {
            if let Some(uri) = extract_json_string(msg, "uri") {
                docs.remove(&uri);
            }
            (None, false)
        }
        "textDocument/completion" => {
            let items: Vec<String> = completions()
                .iter()
                .map(|(label, detail)| {
                    format!(
                        r#"{{"label":"{}","detail":"{}"}}"#,
                        json_escape(label),
                        json_escape(detail)
                    )
                })
                .collect();
            let resp = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":[{}]}}"#,
                items.join(",")
            );
            (Some(resp), false)
        }
        "textDocument/hover" => {
            let uri = extract_json_string(msg, "uri");
            let line = extract_json_uint(msg, "line").unwrap_or(0);
            let ch = extract_json_uint(msg, "character").unwrap_or(0);
            let doc_text = uri.as_deref().and_then(|u| docs.get(u)).map(String::as_str);
            let hover = doc_text
                .and_then(|t| word_at(t, line, ch))
                .and_then(|w| hover_doc(&w));
            let resp = if let Some(text) = hover {
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"result":{{"contents":{{"kind":"markdown","value":"{}"}}}}}}"#,
                    json_escape(text)
                )
            } else {
                format!(r#"{{"jsonrpc":"2.0","id":{id},"result":null}}"#)
            };
            (Some(resp), false)
        }
        _ => {
            if id != "null" {
                let resp = format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"Method not found: {}"}}}}"#,
                    json_escape(&method)
                );
                (Some(resp), false)
            } else {
                (None, false)
            }
        }
    }
}

fn send_msg(stdout: &mut impl Write, body: &str) {
    let _ = write!(stdout, "Content-Length: {}\r\n\r\n{}", body.len(), body);
    let _ = stdout.flush();
}

fn read_msg(stdin: &mut impl BufRead) -> Option<String> {
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if stdin.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            content_len = rest.trim().parse().unwrap_or(0);
        }
    }
    if content_len == 0 {
        return None;
    }
    let mut buf = vec![0u8; content_len];
    stdin.read_exact(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn main() {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    let mut docs = HashMap::new();

    while let Some(msg) = read_msg(&mut reader) {
        let (resp, should_exit) = handle_message(&msg, &mut docs);
        if let Some(body) = resp {
            send_msg(&mut writer, &body);
        }
        if should_exit {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reports_missing_by_clause_diagnostic() {
        let src = "contract Bad\n  action ping()\n    does\n      return\n";
        let diags = analyze_source(src);
        assert!(diags.iter().any(|(code, ..)| code == "E0201"));
    }

    #[test]
    fn provides_std_completions_and_hover() {
        assert!(completions().iter().any(|(k, _)| *k == "std::token"));
        assert!(hover_doc("resource").is_some());
        assert!(hover_doc("automated").is_some());
    }

    #[test]
    fn provides_expanded_completions_and_hover_docs() {
        let expected = [
            "role",
            "const",
            "struct",
            "enum",
            "error",
            "event",
            "requires",
            "ensures",
            "emits",
            "transfer",
            "mint",
            "burn",
            "create",
            "destroy",
            "call",
            "old",
            "caller",
            "owner",
            "singleton",
            "indexed",
            "timestamp",
            "decimals",
            "system_create_account",
            "spl_initialize_mint",
            "spl_mint_to",
            "spl_transfer",
            "spl_burn",
            "require_owner",
        ];
        let comp_labels: Vec<&str> = completions().iter().map(|(k, _)| *k).collect();
        for kw in expected {
            assert!(
                comp_labels.contains(&kw),
                "missing completion for '{kw}'"
            );
            assert!(
                hover_doc(kw).is_some(),
                "missing hover doc for '{kw}'"
            );
        }
        assert!(comp_labels.contains(&"Dict<Address, u128>"));
        assert!(hover_doc("Dict").is_some());
    }

    #[test]
    fn decodes_unicode_escapes_and_surrogate_pairs_in_json_strings() {
        let msg = r#"{"text":"hello \u0041 \u000a \ud83d\ude00 world"}"#;
        let decoded = extract_json_string(msg, "text").unwrap();
        assert_eq!(decoded, "hello A \n 😀 world");

        let invalid = r#"{"text":"bad \uZZZZ ok"}"#;
        let decoded_invalid = extract_json_string(invalid, "text").unwrap();
        assert_eq!(decoded_invalid, "bad \\uZZZZ ok");
    }

    #[test]
    fn reads_case_insensitive_content_length_headers() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"shutdown"}"#;
        let wire_lower = format!("content-length: {}\r\n\r\n{}", body.len(), body);
        let mut cur = Cursor::new(wire_lower.as_bytes());
        assert_eq!(read_msg(&mut cur).as_deref(), Some(body));

        let wire_upper = format!("CONTENT-LENGTH: {}\r\nX-Extra: foo\r\n\r\n{}", body.len(), body);
        let mut cur2 = Cursor::new(wire_upper.as_bytes());
        assert_eq!(read_msg(&mut cur2).as_deref(), Some(body));
    }

    #[test]
    fn did_close_removes_document_from_state() {
        let mut docs = HashMap::new();
        let open_msg = r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///close_test.zork","text":"contract Ok\n  entity E\n    x: u64\n"}}}"#;
        let (_, _) = handle_message(open_msg, &mut docs);
        assert!(docs.contains_key("file:///close_test.zork"));

        let close_msg = r#"{"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":"file:///close_test.zork"}}}"#;
        let (resp, exit) = handle_message(close_msg, &mut docs);
        assert!(resp.is_none());
        assert!(!exit);
        assert!(!docs.contains_key("file:///close_test.zork"));

        let hover_msg = r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///close_test.zork"},"position":{"line":1,"character":3}}}"#;
        let (hover, _) = handle_message(hover_msg, &mut docs);
        assert_eq!(hover.unwrap(), r#"{"jsonrpc":"2.0","id":5,"result":null}"#);
    }

    #[test]
    fn returns_method_not_found_for_unknown_request_with_id() {
        let mut docs = HashMap::new();
        let (resp, exit) = handle_message(
            r#"{"jsonrpc":"2.0","id":99,"method":"textDocument/unknownMethod"}"#,
            &mut docs,
        );
        assert!(!exit);
        let resp = resp.unwrap();
        assert!(resp.contains(r#""id":99"#));
        assert!(resp.contains(r#""code":-32601"#));

        let (resp_str, _) = handle_message(
            r#"{"jsonrpc":"2.0","id":"req-1","method":"custom/ping"}"#,
            &mut docs,
        );
        let resp_str = resp_str.unwrap();
        assert!(resp_str.contains(r#""id":"req-1""#));
        assert!(resp_str.contains(r#""code":-32601"#));

        let (notif, _) = handle_message(
            r#"{"jsonrpc":"2.0","method":"$/cancelRequest"}"#,
            &mut docs,
        );
        assert!(notif.is_none());

        let (null_id, _) = handle_message(
            r#"{"jsonrpc":"2.0","id":null,"method":"unknown/notif"}"#,
            &mut docs,
        );
        assert!(null_id.is_none());
    }

    #[test]
    fn analyze_source_with_uri_resolves_imports_and_falls_back_gracefully() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let sample_path = workspace_root.join("examples").join("lsp_virtual_check.zork");
        let uri = format!("file://{}", sample_path.display());
        let src = "import std::token\n\ncontract TokenUser\n  action ping(bal: mut TokenBalance, amt: Amount<u128, decimals: 6>)\n    by caller\n    does\n      mint amt to bal\n";
        let diags = analyze_source_with_uri(src, Some(&uri));
        assert!(diags.is_empty(), "expected no diagnostics, got: {diags:?}");

        // Verify std::token was actually merged: minting decimals:8 into TokenBalance (decimals:6) triggers E0204
        let mismatch_src = "import std::token\n\ncontract Mismatch\n  action bad(bal: mut TokenBalance, amt: Amount<u128, decimals: 8>)\n    by caller\n    does\n      mint amt to bal\n";
        let mismatch_diags = analyze_source_with_uri(mismatch_src, Some(&uri));
        assert!(
            mismatch_diags.iter().any(|(code, ..)| code == "E0204"),
            "expected E0204 when std::token is resolved, got: {mismatch_diags:?}"
        );

        // Non-existent file/import falls back gracefully without crashing
        let missing_src = "import missing::mod_a\n\ncontract Fallback\n  action ping()\n    by caller\n    does\n      return\n";
        let diags_missing = analyze_source_with_uri(missing_src, Some("file:///nonexistent/dir/test.zork"));
        assert!(diags_missing.is_empty(), "expected graceful fallback, got: {diags_missing:?}");

        let diags_none = analyze_source_with_uri(missing_src, None);
        assert!(diags_none.is_empty());
    }

    #[test]
    fn dispatches_jsonrpc_lifecycle_diagnostics_completion_and_hover() {
        let mut docs = HashMap::new();
        let (init, exit) = handle_message(r#"{"jsonrpc":"2.0","id":42,"method":"initialize"}"#, &mut docs);
        assert!(!exit);
        assert!(init.unwrap().contains("\"id\":42"));

        let open_msg = r#"{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///a.zork","text":"contract Bad\n  action ping()\n    does\n      return\n"}}}"#;
        let (diags, _) = handle_message(open_msg, &mut docs);
        assert!(diags.unwrap().contains("E0201"));

        let hover_msg = r#"{"jsonrpc":"2.0","id":7,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///a.zork"},"position":{"line":0,"character":2}}}"#;
        let (hover, _) = handle_message(hover_msg, &mut docs);
        assert!(hover.unwrap().contains("\"id\":7"));

        let comp_msg = r#"{"jsonrpc":"2.0","id":8,"method":"textDocument/completion"}"#;
        let (comp, _) = handle_message(comp_msg, &mut docs);
        let comp = comp.unwrap();
        assert!(comp.contains("\"id\":8") && comp.contains("std::token"));

        let (shut, exit) = handle_message(r#"{"jsonrpc":"2.0","id":9,"method":"shutdown"}"#, &mut docs);
        assert!(!exit);
        assert!(shut.unwrap().contains("\"id\":9"));

        let (_, exit) = handle_message(r#"{"jsonrpc":"2.0","method":"exit"}"#, &mut docs);
        assert!(exit);
    }
}

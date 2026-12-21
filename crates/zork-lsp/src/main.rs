//! Zero-dependency Language Server Protocol (LSP) server for Zork (.zork).
//!
//! Supports over stdio JSON-RPC 2.0:
//! - Real-time diagnostics (`E0001`-`E0209`) on `didOpen`/`didChange`
//! - Autocomplete (`std::` imports, keywords, types, clauses) on `textDocument/completion`
//! - Hover docs for core Zork concepts on `textDocument/hover`

use std::collections::HashMap;
#[allow(unused_imports)]
use std::io::{self, BufRead, Read, Write};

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

pub fn analyze_source(text: &str) -> Vec<(String, String, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    match zork_syntax::parse_source(text) {
        Err(d) => {
            let (sl, sc) = offset_to_line_col(text, d.span.start);
            let (el, ec) = offset_to_line_col(text, d.span.end.max(d.span.start + 1));
            out.push((d.code.to_string(), d.message, sl, sc, el, ec));
        }
        Ok(prog) => {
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
        ("resource", "Declare linear Move-style value"),
        ("init", "Deploy-time constructor"),
        ("action", "State-changing entrypoint (requires `by`)"),
        ("automated", "Keeper-triggered schedule (`every ... when ...`)"),
        ("invariant", "Z3 SMT-verified contract property"),
        ("Amount<u128, decimals: 6>", "Domain-safe fixed-decimal token amount"),
        ("List<Address>", "Dynamic list type"),
        ("Array<u128, 4>", "Fixed-length array type"),
        ("Map<Address, u128>", "Key-value mapping type"),
        ("Dict<Address, u128>", "Key-value dictionary type"),
    ]
}

pub fn hover_doc(word: &str) -> Option<&'static str> {
    Some(match word {
        "entity" => "Shared on-chain record passed explicitly as `name: Type` or `name: mut Type`.",
        "resource" => "Linear Move-style value: cannot be double-destroyed (`E0203`) or self-transferred (`E0208`).",
        "by" => "Mandatory authorization clause (`by caller`, `by anyone`, `by owner`, or `by <expr>`). Checked by `E0201`.",
        "automated" => "Keeper-triggered automation (`automated every <interval> [when <cond>]`). Emits Chainlink `checkUpkeep`/`performUpkeep` on EVM.",
        "init" => "Deploy-time constructor. On EVM, decodes ABI-encoded args via `codecopy` and rejects `address(0)`.",
        "invariant" => "Formal contract property checked with Z3 via `zorkc verify`.",
        "Amount" => "Decimal-safe numeric type (`Amount<u128, decimals: N>`). Prevents mixing decimals (`E0204`).",
        "view" => "Read-only query function; mutations and external calls are rejected (`E0206`).",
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
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(msg: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = msg.find(&pat)? + pat.len();
    let rest = msg[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => out.push(other),
                    }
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
    let diags = analyze_source(text);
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
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"capabilities":{{"textDocumentSync":1,"hoverProvider":true,"completionProvider":{{"triggerCharacters":[":","."]}}}},"serverInfo":{{"name":"zork-lsp","version":"0.2.0"}}}}}}"#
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
        _ => (None, false),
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
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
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

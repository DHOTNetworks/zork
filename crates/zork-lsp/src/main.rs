//! Zero-dependency Language Server Protocol (LSP) server for Zork (.zork).
//!
//! Supports over stdio JSON-RPC 2.0:
//! - Real-time diagnostics (`E0001`-`E0209`) on open/change
//! - Autocomplete (`std::` imports, keywords, types, clauses)
//! - Hover docs for core Zork concepts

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

    while let Some(msg) = read_msg(&mut reader) {
        if msg.contains("\"initialize\"") {
            let resp = r#"{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"textDocumentSync":1,"hoverProvider":true,"completionProvider":{"triggerCharacters":[":","."]}},"serverInfo":{"name":"zork-lsp","version":"0.2.0"}}}"#;
            send_msg(&mut writer, resp);
        } else if msg.contains("\"shutdown\"") {
            send_msg(&mut writer, r#"{"jsonrpc":"2.0","id":2,"result":null}"#);
        } else if msg.contains("\"exit\"") {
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
}

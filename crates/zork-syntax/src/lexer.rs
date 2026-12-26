use zork_diagnostics::{Diagnostic, Severity, Span};

use crate::token::{lookup_keyword, Token, TokenKind};

fn is_valid_int_suffix(suffix: &str) -> bool {
    matches!(
        suffix,
        "u8" | "u16" | "u32" | "u64" | "u128" | "u256" | "i8" | "i16" | "i32" | "i64" | "i128" | "i256"
    )
}

pub fn lex(source: &str) -> Result<Vec<Token>, Diagnostic> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut tokens = Vec::new();
    let mut indent_stack: Vec<usize> = vec![0];
    let mut at_line_start = true;

    while pos < len {
        if at_line_start {
            let line_start = pos;
            let mut spaces = 0usize;
            while pos < len {
                match bytes[pos] {
                    b' ' => {
                        spaces += 1;
                        pos += 1;
                    }
                    b'\t' => {
                        return Err(Diagnostic {
                            severity: Severity::Error,
                            code: "E0001",
                            message: "tabs are not allowed for indentation; use 2 spaces".into(),
                            span: Span { start: pos, end: pos + 1 },
                        });
                    }
                    b'\r' => pos += 1,
                    _ => break,
                }
            }

            // Skip blank lines and comment-only lines
            if pos >= len || bytes[pos] == b'\n' || bytes[pos] == b'#' {
                if pos < len && bytes[pos] == b'#' {
                    while pos < len && bytes[pos] != b'\n' {
                        pos += 1;
                    }
                }
                if pos < len && bytes[pos] == b'\n' {
                    pos += 1;
                }
                continue;
            }

            let current = *indent_stack.last().unwrap_or(&0);
            if spaces > current {
                indent_stack.push(spaces);
                tokens.push(Token::new(TokenKind::Indent, line_start, pos));
            } else if spaces < current {
                while let Some(&top) = indent_stack.last() {
                    if top > spaces {
                        indent_stack.pop();
                        tokens.push(Token::new(TokenKind::Dedent, line_start, pos));
                    } else {
                        break;
                    }
                }
                if *indent_stack.last().unwrap_or(&0) != spaces {
                    return Err(Diagnostic {
                        severity: Severity::Error,
                        code: "E0002",
                        message: format!("inconsistent indentation: {} spaces", spaces),
                        span: Span { start: line_start, end: pos },
                    });
                }
            }
            at_line_start = false;
        }

        if pos >= len {
            break;
        }

        let b = bytes[pos];
        match b {
            b' ' | b'\r' => pos += 1,
            b'\n' => {
                if !matches!(
                    tokens.last().map(|t| &t.kind),
                    Some(TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent) | None
                ) {
                    tokens.push(Token::new(TokenKind::Newline, pos, pos + 1));
                }
                pos += 1;
                at_line_start = true;
            }
            b'#' => {
                while pos < len && bytes[pos] != b'\n' {
                    pos += 1;
                }
            }
            b'(' => { tokens.push(Token::new(TokenKind::LParen, pos, pos + 1)); pos += 1; }
            b')' => { tokens.push(Token::new(TokenKind::RParen, pos, pos + 1)); pos += 1; }
            b'[' => { tokens.push(Token::new(TokenKind::LBracket, pos, pos + 1)); pos += 1; }
            b']' => { tokens.push(Token::new(TokenKind::RBracket, pos, pos + 1)); pos += 1; }
            b'{' => { tokens.push(Token::new(TokenKind::LBrace, pos, pos + 1)); pos += 1; }
            b'}' => { tokens.push(Token::new(TokenKind::RBrace, pos, pos + 1)); pos += 1; }
            b',' => { tokens.push(Token::new(TokenKind::Comma, pos, pos + 1)); pos += 1; }
            b'.' => { tokens.push(Token::new(TokenKind::Dot, pos, pos + 1)); pos += 1; }
            b'@' => { tokens.push(Token::new(TokenKind::At, pos, pos + 1)); pos += 1; }
            b'+' => { tokens.push(Token::new(TokenKind::Plus, pos, pos + 1)); pos += 1; }
            b'*' => { tokens.push(Token::new(TokenKind::Star, pos, pos + 1)); pos += 1; }
            b'/' => { tokens.push(Token::new(TokenKind::Slash, pos, pos + 1)); pos += 1; }
            b'%' => { tokens.push(Token::new(TokenKind::Percent, pos, pos + 1)); pos += 1; }
            b':' => {
                if pos + 1 < len && bytes[pos + 1] == b':' {
                    tokens.push(Token::new(TokenKind::ColonColon, pos, pos + 2));
                    pos += 2;
                } else {
                    tokens.push(Token::new(TokenKind::Colon, pos, pos + 1));
                    pos += 1;
                }
            }
            b'-' => {
                if pos + 1 < len && bytes[pos + 1] == b'>' {
                    tokens.push(Token::new(TokenKind::Arrow, pos, pos + 2));
                    pos += 2;
                } else {
                    tokens.push(Token::new(TokenKind::Minus, pos, pos + 1));
                    pos += 1;
                }
            }
            b'=' => {
                if pos + 1 < len && bytes[pos + 1] == b'=' {
                    tokens.push(Token::new(TokenKind::EqEq, pos, pos + 2));
                    pos += 2;
                } else {
                    tokens.push(Token::new(TokenKind::Eq, pos, pos + 1));
                    pos += 1;
                }
            }
            b'!' => {
                if pos + 1 < len && bytes[pos + 1] == b'=' {
                    tokens.push(Token::new(TokenKind::NotEq, pos, pos + 2));
                    pos += 2;
                } else {
                    return Err(Diagnostic {
                        severity: Severity::Error,
                        code: "E0003",
                        message: "unexpected '!'; use 'not' for boolean negation".into(),
                        span: Span { start: pos, end: pos + 1 },
                    });
                }
            }
            b'<' => {
                if pos + 1 < len && bytes[pos + 1] == b'=' {
                    tokens.push(Token::new(TokenKind::LtEq, pos, pos + 2));
                    pos += 2;
                } else {
                    tokens.push(Token::new(TokenKind::Lt, pos, pos + 1));
                    pos += 1;
                }
            }
            b'>' => {
                if pos + 1 < len && bytes[pos + 1] == b'=' {
                    tokens.push(Token::new(TokenKind::GtEq, pos, pos + 2));
                    pos += 2;
                } else {
                    tokens.push(Token::new(TokenKind::Gt, pos, pos + 1));
                    pos += 1;
                }
            }
            b'"' => {
                let start = pos;
                pos += 1;
                let mut val = String::new();
                let mut closed = false;
                while pos < len {
                    let ch = bytes[pos];
                    if ch == b'\\' && pos + 1 < len {
                        pos += 1;
                        match bytes[pos] {
                            b'n' => {
                                val.push('\n');
                                pos += 1;
                            }
                            b'r' => {
                                val.push('\r');
                                pos += 1;
                            }
                            b't' => {
                                val.push('\t');
                                pos += 1;
                            }
                            b'0' => {
                                val.push('\0');
                                pos += 1;
                            }
                            b'"' => {
                                val.push('"');
                                pos += 1;
                            }
                            b'\\' => {
                                val.push('\\');
                                pos += 1;
                            }
                            _ => {
                                let escaped = source[pos..].chars().next().unwrap();
                                val.push(escaped);
                                pos += escaped.len_utf8();
                            }
                        }
                    } else if ch == b'"' {
                        pos += 1;
                        closed = true;
                        break;
                    } else {
                        let decoded = source[pos..].chars().next().unwrap();
                        val.push(decoded);
                        pos += decoded.len_utf8();
                    }
                }
                if !closed {
                    return Err(Diagnostic {
                        severity: Severity::Error,
                        code: "E0004",
                        message: "unterminated string literal".into(),
                        span: Span { start, end: pos },
                    });
                }
                tokens.push(Token::new(TokenKind::Str(val), start, pos));
            }
            b'0'..=b'9' => {
                let start = pos;
                if b == b'0' && pos + 1 < len && (bytes[pos + 1] == b'x' || bytes[pos + 1] == b'X') {
                    pos += 2;
                    let digits_start = pos;
                    while pos < len && (bytes[pos].is_ascii_hexdigit() || bytes[pos] == b'_') {
                        pos += 1;
                    }
                    let has_hex_digits = source[digits_start..pos].bytes().any(|c| c.is_ascii_hexdigit());
                    if pos < len && (bytes[pos] == b'u' || bytes[pos] == b'i') {
                        let suffix_start = pos;
                        while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                            pos += 1;
                        }
                        if !has_hex_digits {
                            return Err(Diagnostic {
                                severity: Severity::Error,
                                code: "E0006",
                                message: format!(
                                    "invalid hexadecimal literal '{}': missing hex digits before suffix",
                                    &source[start..pos]
                                ),
                                span: Span { start, end: pos },
                            });
                        }
                        let suffix = &source[suffix_start..pos];
                        if !is_valid_int_suffix(suffix) {
                            return Err(Diagnostic {
                                severity: Severity::Error,
                                code: "E0006",
                                message: format!("invalid integer literal suffix '{}'", suffix),
                                span: Span { start: suffix_start, end: pos },
                            });
                        }
                    }
                    tokens.push(Token::new(TokenKind::Hex(source[start..pos].replace('_', "")), start, pos));
                } else {
                    let mut is_decimal = false;
                    while pos < len && (bytes[pos].is_ascii_digit() || bytes[pos] == b'_') {
                        pos += 1;
                    }
                    if pos + 1 < len && bytes[pos] == b'.' && bytes[pos + 1].is_ascii_digit() {
                        is_decimal = true;
                        pos += 1;
                        while pos < len && (bytes[pos].is_ascii_digit() || bytes[pos] == b'_') {
                            pos += 1;
                        }
                    }
                    if !is_decimal && pos < len && (bytes[pos] == b'u' || bytes[pos] == b'i') {
                        let suffix_start = pos;
                        while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                            pos += 1;
                        }
                        let suffix = &source[suffix_start..pos];
                        if !is_valid_int_suffix(suffix) {
                            return Err(Diagnostic {
                                severity: Severity::Error,
                                code: "E0006",
                                message: format!("invalid integer literal suffix '{}'", suffix),
                                span: Span { start: suffix_start, end: pos },
                            });
                        }
                    }
                    let text = source[start..pos].replace('_', "");
                    let kind = if is_decimal {
                        TokenKind::Decimal(text)
                    } else {
                        TokenKind::Int(text)
                    };
                    tokens.push(Token::new(kind, start, pos));
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = pos;
                while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                    pos += 1;
                }
                let word = &source[start..pos];
                let kind = lookup_keyword(word).unwrap_or_else(|| TokenKind::Ident(word.to_string()));
                tokens.push(Token::new(kind, start, pos));
            }
            _ => {
                let ch = source[pos..].chars().next().unwrap();
                let end = pos + ch.len_utf8();
                return Err(Diagnostic {
                    severity: Severity::Error,
                    code: "E0005",
                    message: format!("unexpected character '{}'", ch),
                    span: Span { start: pos, end },
                });
            }
        }
    }

    if !matches!(tokens.last().map(|t| &t.kind), Some(TokenKind::Newline | TokenKind::Dedent) | None) {
        tokens.push(Token::new(TokenKind::Newline, len, len));
    }
    while indent_stack.len() > 1 {
        indent_stack.pop();
        tokens.push(Token::new(TokenKind::Dedent, len, len));
    }
    tokens.push(Token::new(TokenKind::Eof, len, len));
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_utf8_string_literals_without_corruption() {
        let src = "let s = \"héllo 世界 🚀 café\"\n";
        let tokens = lex(src).expect("UTF-8 string should lex cleanly");
        assert!(tokens.iter().any(|t| matches!(
            &t.kind,
            TokenKind::Str(v) if v == "héllo 世界 🚀 café"
        )));
    }

    #[test]
    fn lexes_all_string_escape_sequences() {
        let src = "let s = \"a\\nb\\rc\\td\\0e\\\"f\\\\g\"\n";
        let tokens = lex(src).expect("escaped string should lex cleanly");
        assert!(tokens.iter().any(|t| matches!(
            &t.kind,
            TokenKind::Str(v) if v == "a\nb\rc\td\0e\"f\\g"
        )));
    }
}

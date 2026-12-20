//! Lexer, AST, and flat clause-based parser for Zork.

pub mod ast;
pub mod lexer;
pub mod parser;
pub mod token;

use zork_diagnostics::Diagnostic;

pub fn parse_source(source: &str) -> Result<ast::Program, Diagnostic> {
    let tokens = lexer::lex(source)?;
    parser::Parser::new(tokens).parse_program()
}

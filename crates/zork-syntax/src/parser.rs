use zork_diagnostics::{Diagnostic, Severity, Span};

use crate::ast::*;
use crate::token::{Token, TokenKind};

pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len().saturating_sub(1) {
            self.pos += 1;
        }
        tok
    }

    fn err(&self, message: impl Into<String>, span: Span) -> Diagnostic {
        Diagnostic {
            severity: Severity::Error,
            code: "E0100",
            message: message.into(),
            span,
        }
    }

    fn expect(&mut self, expected: TokenKind) -> Result<Token, Diagnostic> {
        let tok = self.peek().clone();
        if std::mem::discriminant(&tok.kind) == std::mem::discriminant(&expected) {
            Ok(self.bump())
        } else {
            Err(self.err(format!("expected {:?}, found {:?}", expected, tok.kind), tok.span))
        }
    }

    fn expect_ident(&mut self) -> Result<(String, Span), Diagnostic> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(name) => Ok((name, tok.span)),
            TokenKind::Caller => Ok(("caller".into(), tok.span)),
            TokenKind::Owner => Ok(("owner".into(), tok.span)),
            TokenKind::From => Ok(("from".into(), tok.span)),
            TokenKind::To => Ok(("to".into(), tok.span)),
            TokenKind::Mint => Ok(("mint".into(), tok.span)),
            TokenKind::Transfer => Ok(("transfer".into(), tok.span)),
            TokenKind::Burn => Ok(("burn".into(), tok.span)),
            TokenKind::By => Ok(("by".into(), tok.span)),
            TokenKind::Version => Ok(("version".into(), tok.span)),
            TokenKind::Role => Ok(("role".into(), tok.span)),
            TokenKind::Seed => Ok(("seed".into(), tok.span)),
            TokenKind::Error => Ok(("error".into(), tok.span)),
            other => Err(self.err(format!("expected identifier, found {:?}", other), tok.span)),
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek().kind, TokenKind::Newline) {
            self.bump();
        }
    }

    pub fn parse_program(&mut self) -> Result<Program, Diagnostic> {
        let mut imports = Vec::new();
        let mut interfaces = Vec::new();
        let mut contracts = Vec::new();
        self.skip_newlines();
        while !matches!(self.peek().kind, TokenKind::Eof) {
            if matches!(self.peek().kind, TokenKind::Import) {
                imports.extend(self.parse_import()?);
            } else if matches!(self.peek().kind, TokenKind::Interface) {
                interfaces.push(self.parse_interface()?);
            } else {
                contracts.push(self.parse_contract()?);
            }
            self.skip_newlines();
        }
        Ok(Program { imports, interfaces, contracts })
    }

    fn parse_import(&mut self) -> Result<Vec<String>, Diagnostic> {
        let start = self.expect(TokenKind::Import)?.span;
        let mut prefix = String::new();
        let mut expanded = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Newline | TokenKind::Eof) {
            match self.peek().kind.clone() {
                TokenKind::LBrace => {
                    if !prefix.ends_with("::") {
                        return Err(self.err(
                            "expected '::' before '{' in import statement",
                            self.peek().span,
                        ));
                    }
                    self.bump();
                    let mut items = Vec::new();
                    while !matches!(
                        self.peek().kind,
                        TokenKind::RBrace | TokenKind::Newline | TokenKind::Eof
                    ) {
                        let (item, _) = self.expect_ident()?;
                        items.push(format!("{prefix}{item}"));
                        if matches!(self.peek().kind, TokenKind::Comma) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(TokenKind::RBrace)?;
                    if items.is_empty() {
                        return Err(self.err("empty import brace list", start));
                    }
                    expanded.extend(items);
                    break;
                }
                TokenKind::Ident(s) => {
                    self.bump();
                    prefix.push_str(&s);
                }
                TokenKind::ColonColon => {
                    self.bump();
                    prefix.push_str("::");
                }
                TokenKind::Dot => {
                    self.bump();
                    prefix.push('.');
                }
                TokenKind::Slash => {
                    self.bump();
                    prefix.push('/');
                }
                _ => {
                    let (kw, _) = self.expect_ident()?;
                    prefix.push_str(&kw);
                }
            }
        }
        if !matches!(self.peek().kind, TokenKind::Eof) {
            self.expect(TokenKind::Newline)?;
        }
        if expanded.is_empty() {
            if prefix.is_empty() || prefix.ends_with("::") {
                return Err(self.err("expected module path after 'import'", start));
            }
            expanded.push(prefix);
        }
        Ok(expanded)
    }

    fn parse_interface(&mut self) -> Result<InterfaceDecl, Diagnostic> {
        let start = self.expect(TokenKind::Interface)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Newline)?;
        let mut methods = Vec::new();
        if matches!(self.peek().kind, TokenKind::Indent) {
            self.bump();
            while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                self.skip_newlines();
                if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                    break;
                }
                if matches!(self.peek().kind, TokenKind::At) {
                    while !matches!(self.peek().kind, TokenKind::Newline | TokenKind::Eof) {
                        self.bump();
                    }
                    self.skip_newlines();
                    continue;
                }
                match self.peek().kind {
                    TokenKind::View => {
                        let mspan = self.bump().span;
                        let (mname, _) = self.expect_ident()?;
                        let params = self.parse_param_list()?;
                        self.expect(TokenKind::Arrow)?;
                        let ret_ty = self.parse_type()?;
                        self.expect(TokenKind::Newline)?;
                        methods.push(InterfaceMethod {
                            name: mname,
                            is_view: true,
                            params,
                            ret_ty: Some(ret_ty),
                            span: mspan,
                        });
                    }
                    TokenKind::Action => {
                        let mspan = self.bump().span;
                        let (mname, _) = self.expect_ident()?;
                        let params = self.parse_param_list()?;
                        let ret_ty = if matches!(self.peek().kind, TokenKind::Arrow) {
                            self.bump();
                            Some(self.parse_type()?)
                        } else {
                            None
                        };
                        self.expect(TokenKind::Newline)?;
                        methods.push(InterfaceMethod {
                            name: mname,
                            is_view: false,
                            params,
                            ret_ty,
                            span: mspan,
                        });
                    }
                    TokenKind::Event => {
                        let _ = self.parse_event()?;
                    }
                    TokenKind::Error => {
                        let _ = self.parse_error()?;
                    }
                    _ => {
                        let t = self.peek().clone();
                        return Err(self.err(
                            format!("unexpected item in interface '{}': {:?}", name, t.kind),
                            t.span,
                        ));
                    }
                }
            }
            if matches!(self.peek().kind, TokenKind::Dedent) {
                self.bump();
            }
        }
        Ok(InterfaceDecl {
            name,
            methods,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_contract(&mut self) -> Result<Contract, Diagnostic> {
        let start = self.expect(TokenKind::Contract)?.span;
        let (name, _) = self.expect_ident()?;
        let mut implements = Vec::new();
        if matches!(self.peek().kind, TokenKind::Implements) {
            self.bump();
            loop {
                let (iface, _) = self.expect_ident()?;
                implements.push(iface);
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;

        let mut version = None;
        let mut upgradeable = None;
        let mut items = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            if matches!(self.peek().kind, TokenKind::At) {
                // Skip @attr(...) decorator line
                while !matches!(self.peek().kind, TokenKind::Newline | TokenKind::Eof) {
                    self.bump();
                }
                self.skip_newlines();
                continue;
            }
            match self.peek().kind {
                TokenKind::Version => {
                    self.bump();
                    let tok = self.bump();
                    if let TokenKind::Int(v) = tok.kind {
                        version = Some(v.parse::<u64>().map_err(|_| {
                            self.err(format!("invalid contract version '{}'", v), tok.span)
                        })?);
                    } else {
                        return Err(self.err(
                            format!("expected integer version, found {:?}", tok.kind),
                            tok.span,
                        ));
                    }
                    self.expect(TokenKind::Newline)?;
                }
                TokenKind::Const => items.push(ContractItem::Const(self.parse_const()?)),
                TokenKind::Role => items.push(ContractItem::Role(self.parse_role()?)),
                TokenKind::Enum => items.push(ContractItem::Enum(self.parse_enum()?)),
                TokenKind::Upgradeable => {
                    self.bump();
                    self.expect(TokenKind::By)?;
                    upgradeable = Some(self.parse_expr()?);
                    self.expect(TokenKind::Newline)?;
                }
                TokenKind::Ident(ref s)
                    if s == "singleton"
                        && matches!(
                            self.tokens.get(self.pos + 1).map(|t| &t.kind),
                            Some(TokenKind::Entity)
                        ) =>
                {
                    items.push(ContractItem::Entity(self.parse_entity()?));
                }
                TokenKind::Entity => items.push(ContractItem::Entity(self.parse_entity()?)),
                TokenKind::Resource => items.push(ContractItem::Resource(self.parse_resource()?)),
                TokenKind::Struct => items.push(ContractItem::Struct(self.parse_struct()?)),
                TokenKind::Event => items.push(ContractItem::Event(self.parse_event()?)),
                TokenKind::Error => items.push(ContractItem::Error(self.parse_error()?)),
                TokenKind::Invariant => items.push(ContractItem::Invariant(self.parse_invariant()?)),
                TokenKind::Init => items.push(ContractItem::Init(self.parse_init()?)),
                TokenKind::Ident(ref s)
                    if s == "payable"
                        && matches!(
                            self.tokens.get(self.pos + 1).map(|t| &t.kind),
                            Some(TokenKind::Action)
                        ) =>
                {
                    items.push(ContractItem::Action(self.parse_action()?));
                }
                TokenKind::Action => items.push(ContractItem::Action(self.parse_action()?)),
                TokenKind::View => items.push(ContractItem::View(self.parse_view()?)),
                TokenKind::Helper => items.push(ContractItem::Helper(self.parse_helper()?)),
                _ => {
                    let t = self.peek().clone();
                    return Err(self.err(format!("unexpected contract item: {:?}", t.kind), t.span));
                }
            }
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(Contract {
            name,
            version,
            upgradeable,
            implements,
            items,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_const(&mut self) -> Result<ConstDecl, Diagnostic> {
        let start = self.expect(TokenKind::Const)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Colon)?;
        let ty = self.parse_type()?;
        self.expect(TokenKind::Eq)?;
        let value = self.parse_expr()?;
        self.expect(TokenKind::Newline)?;
        Ok(ConstDecl {
            name,
            ty,
            value,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_role(&mut self) -> Result<RoleDecl, Diagnostic> {
        let start = self.expect(TokenKind::Role)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Eq)?;
        let target = self.parse_expr()?;
        self.expect(TokenKind::Newline)?;
        Ok(RoleDecl { name, target, span: start })
    }

    fn parse_enum(&mut self) -> Result<EnumDecl, Diagnostic> {
        let start = self.expect(TokenKind::Enum)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;
        let mut variants = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            let (v, _) = self.expect_ident()?;
            variants.push(v);
            if matches!(self.peek().kind, TokenKind::LParen) {
                let mut depth = 1;
                self.bump();
                while depth > 0 && !matches!(self.peek().kind, TokenKind::Eof) {
                    match self.bump().kind {
                        TokenKind::LParen => depth += 1,
                        TokenKind::RParen => depth -= 1,
                        _ => {}
                    }
                }
            }
            self.expect(TokenKind::Newline)?;
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(EnumDecl { name, variants, span: start })
    }

    fn parse_entity(&mut self) -> Result<EntityDecl, Diagnostic> {
        let (is_singleton, start) = match &self.peek().kind {
            TokenKind::Ident(s) if s == "singleton" => {
                let sp = self.bump().span;
                self.expect(TokenKind::Entity)?;
                (true, sp)
            }
            _ => (false, self.expect(TokenKind::Entity)?.span),
        };
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;
        let mut seeds = Vec::new();
        let mut fields = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            if matches!(self.peek().kind, TokenKind::Seed)
                && matches!(self.tokens.get(self.pos + 1).map(|t| &t.kind), Some(TokenKind::LBracket))
            {
                self.bump();
                self.expect(TokenKind::LBracket)?;
                while !matches!(self.peek().kind, TokenKind::RBracket) {
                    seeds.push(self.parse_expr()?);
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RBracket)?;
                self.expect(TokenKind::Newline)?;
            } else {
                fields.push(self.parse_field()?);
            }
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(EntityDecl {
            name,
            is_singleton,
            seeds,
            fields,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_resource(&mut self) -> Result<ResourceDecl, Diagnostic> {
        let start = self.expect(TokenKind::Resource)?.span;
        let (name, _) = self.expect_ident()?;
        let fields = self.parse_field_block()?;
        Ok(ResourceDecl {
            name,
            fields,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_struct(&mut self) -> Result<StructDecl, Diagnostic> {
        let start = self.expect(TokenKind::Struct)?.span;
        let (name, _) = self.expect_ident()?;
        let fields = self.parse_field_block()?;
        Ok(StructDecl {
            name,
            fields,
            span: Span { start: start.start, end: self.peek().span.end },
        })
    }

    fn parse_field_block(&mut self) -> Result<Vec<Field>, Diagnostic> {
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;
        let mut fields = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            fields.push(self.parse_field()?);
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(fields)
    }

    fn parse_field(&mut self) -> Result<Field, Diagnostic> {
        let (name, span) = self.expect_ident()?;
        self.expect(TokenKind::Colon)?;
        let ty = self.parse_type()?;
        let default = if matches!(self.peek().kind, TokenKind::Eq) {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        self.expect(TokenKind::Newline)?;
        Ok(Field { name, ty, default, span })
    }

    fn parse_event(&mut self) -> Result<EventDecl, Diagnostic> {
        let start = self.expect(TokenKind::Event)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        let mut indexed = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen) {
            let (pname, pspan) = self.expect_ident()?;
            self.expect(TokenKind::Colon)?;
            let is_indexed = if matches!(&self.peek().kind, TokenKind::Ident(s) if s == "indexed") {
                self.bump();
                true
            } else {
                false
            };
            let ty = self.parse_type()?;
            params.push(Param { name: pname, is_mut: false, ty, span: pspan });
            indexed.push(is_indexed);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        self.expect(TokenKind::Newline)?;
        Ok(EventDecl { name, params, indexed, span: start })
    }

    fn parse_error(&mut self) -> Result<ErrorDecl, Diagnostic> {
        let start = self.expect(TokenKind::Error)?.span;
        let (name, _) = self.expect_ident()?;
        let mut message = None;
        let mut params = Vec::new();
        if matches!(self.peek().kind, TokenKind::LParen) {
            self.bump();
            if let TokenKind::Str(s) = self.peek().kind.clone() {
                self.bump();
                message = Some(s);
            } else {
                while !matches!(self.peek().kind, TokenKind::RParen) {
                    params.push(self.parse_param()?);
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
            self.expect(TokenKind::RParen)?;
        }
        self.expect(TokenKind::Newline)?;
        Ok(ErrorDecl { name, message, params, span: start })
    }

    fn parse_invariant(&mut self) -> Result<InvariantDecl, Diagnostic> {
        let start = self.expect(TokenKind::Invariant)?.span;
        let (name, _) = self.expect_ident()?;
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;
        let condition = self.parse_expr()?;
        self.expect(TokenKind::Newline)?;
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(InvariantDecl { name, condition, span: start })
    }

    fn parse_init(&mut self) -> Result<InitDecl, Diagnostic> {
        let start = self.expect(TokenKind::Init)?.span;
        let params = self.parse_param_list()?;
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;
        let mut requires = Vec::new();
        let mut body = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::At) {
                // Skip @attr(...) decorator line
                while !matches!(self.peek().kind, TokenKind::Newline | TokenKind::Eof) {
                    self.bump();
                }
                self.skip_newlines();
                continue;
            }
            match self.peek().kind {
                TokenKind::Requires => requires.push(self.parse_require()?),
                TokenKind::Does => body = self.parse_does_block()?,
                TokenKind::Dedent | TokenKind::Eof => break,
                _ => {
                    let t = self.peek().clone();
                    return Err(self.err(format!("unexpected clause in init: {:?}", t.kind), t.span));
                }
            }
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(InitDecl { params, requires, body, span: start })
    }

    fn parse_action(&mut self) -> Result<ActionDecl, Diagnostic> {
        let (is_payable, start) = match &self.peek().kind {
            TokenKind::Ident(s) if s == "payable" => {
                let sp = self.bump().span;
                self.expect(TokenKind::Action)?;
                (true, sp)
            }
            _ => (false, self.expect(TokenKind::Action)?.span),
        };
        let (name, _) = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let ret_ty = if matches!(self.peek().kind, TokenKind::Arrow) {
            self.bump();
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(TokenKind::Newline)?;
        self.expect(TokenKind::Indent)?;

        let mut by = None;
        let mut automated = None;
        let mut requires = Vec::new();
        let mut body = Vec::new();
        let mut ensures = Vec::new();
        let mut emits = Vec::new();

        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::At) {
                // Skip @attr(...) decorator line
                while !matches!(self.peek().kind, TokenKind::Newline | TokenKind::Eof) {
                    self.bump();
                }
                self.skip_newlines();
                continue;
            }
            match self.peek().kind {
                TokenKind::By => {
                    self.bump();
                    by = Some(match self.peek().kind {
                        TokenKind::Caller => { self.bump(); AuthClause::Caller }
                        TokenKind::Anyone => { self.bump(); AuthClause::Anyone }
                        TokenKind::Owner => { self.bump(); AuthClause::Owner }
                        _ => AuthClause::Expr(self.parse_expr()?),
                    });
                    self.expect(TokenKind::Newline)?;
                }
                TokenKind::Requires => requires.push(self.parse_require()?),
                TokenKind::Does => body = self.parse_does_block()?,
                TokenKind::Automated => {
                    let span = self.bump().span;
                    self.expect(TokenKind::Every)?;
                    let interval = self.parse_expr()?;
                    let condition = if matches!(self.peek().kind, TokenKind::When) {
                        self.bump();
                        Some(self.parse_expr()?)
                    } else {
                        None
                    };
                    self.expect(TokenKind::Newline)?;
                    automated = Some(AutomationClause { interval, condition, span });
                }
                TokenKind::Ensures => {
                    self.bump();
                    ensures.push(self.parse_expr()?);
                    self.expect(TokenKind::Newline)?;
                }
                TokenKind::Emits => {
                    let es = self.bump().span;
                    let (event_name, _) = self.expect_ident()?;
                    let args = self.parse_arg_list()?;
                    self.expect(TokenKind::Newline)?;
                    emits.push(EmitClause { event_name, args, span: es });
                }
                TokenKind::Dedent | TokenKind::Eof => break,
                _ => {
                    let t = self.peek().clone();
                    return Err(self.err(format!("unexpected clause in action '{}': {:?}", name, t.kind), t.span));
                }
            }
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(ActionDecl {
            name,
            is_payable,
            params,
            ret_ty,
            by,
            automated,
            requires,
            body,
            ensures,
            emits,
            span: start,
        })
    }

    fn parse_view(&mut self) -> Result<ViewDecl, Diagnostic> {
        let start = self.expect(TokenKind::View)?.span;
        let (name, _) = self.expect_ident()?;
        let params = self.parse_param_list()?;
        self.expect(TokenKind::Arrow)?;
        let ret_ty = self.parse_type()?;
        self.expect(TokenKind::Newline)?;
        let body = self.parse_stmt_block()?;
        Ok(ViewDecl { name, params, ret_ty, body, span: start })
    }

    fn parse_helper(&mut self) -> Result<HelperDecl, Diagnostic> {
        let start = self.expect(TokenKind::Helper)?.span;
        let (name, _) = self.expect_ident()?;
        let params = self.parse_param_list()?;
        let ret_ty = if matches!(self.peek().kind, TokenKind::Arrow) {
            self.bump();
            Some(self.parse_type()?)
        } else {
            None
        };
        self.expect(TokenKind::Newline)?;
        let body = self.parse_stmt_block()?;
        Ok(HelperDecl { name, params, ret_ty, body, span: start })
    }

    fn parse_require(&mut self) -> Result<RequireClause, Diagnostic> {
        let span = self.expect(TokenKind::Requires)?.span;
        let condition = self.parse_expr()?;
        let error = if matches!(self.peek().kind, TokenKind::Else) {
            self.bump();
            Some(self.parse_expr()?)
        } else {
            None
        };
        self.expect(TokenKind::Newline)?;
        Ok(RequireClause { condition, error, span })
    }

    fn parse_does_block(&mut self) -> Result<Vec<Stmt>, Diagnostic> {
        self.expect(TokenKind::Does)?;
        self.expect(TokenKind::Newline)?;
        self.parse_stmt_block()
    }

    fn parse_stmt_block(&mut self) -> Result<Vec<Stmt>, Diagnostic> {
        self.expect(TokenKind::Indent)?;
        let mut stmts = Vec::new();
        while !matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
            self.skip_newlines();
            if matches!(self.peek().kind, TokenKind::Dedent | TokenKind::Eof) {
                break;
            }
            stmts.push(self.parse_stmt()?);
        }
        if matches!(self.peek().kind, TokenKind::Dedent) {
            self.bump();
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        match self.peek().kind {
            TokenKind::Let => {
                let span = self.bump().span;
                let is_mut = if matches!(self.peek().kind, TokenKind::Mut) {
                    self.bump();
                    true
                } else {
                    false
                };
                let (name, _) = self.expect_ident()?;
                self.expect(TokenKind::Eq)?;
                let value = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Let { name, is_mut, value, span })
            }
            TokenKind::If => self.parse_if_stmt(),
            TokenKind::For => {
                let span = self.bump().span;
                let (var, _) = self.expect_ident()?;
                self.expect(TokenKind::In)?;
                let iter = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                let body = self.parse_stmt_block()?;
                Ok(Stmt::For { var, iter, body, span })
            }
            TokenKind::Transfer => {
                let span = self.bump().span;
                let amount = self.parse_expr()?;
                self.expect(TokenKind::From)?;
                let from = self.parse_expr()?;
                self.expect(TokenKind::To)?;
                let to = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Transfer { amount, from, to, span })
            }
            TokenKind::Mint => {
                let span = self.bump().span;
                let amount = self.parse_expr()?;
                self.expect(TokenKind::To)?;
                let to = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Mint { amount, to, span })
            }
            TokenKind::Burn => {
                let span = self.bump().span;
                let amount = self.parse_expr()?;
                self.expect(TokenKind::From)?;
                let from = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Burn { amount, from, span })
            }
            TokenKind::Create => {
                let span = self.bump().span;
                let (type_name, _) = self.expect_ident()?;
                self.expect(TokenKind::LParen)?;
                let mut fields = Vec::new();
                while !matches!(self.peek().kind, TokenKind::RParen) {
                    let (fname, _) = self.expect_ident()?;
                    self.expect(TokenKind::Colon)?;
                    let val = self.parse_expr()?;
                    fields.push((fname, val));
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokenKind::RParen)?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Create { type_name, fields, span })
            }
            TokenKind::Destroy => {
                let span = self.bump().span;
                let target = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Destroy { target, span })
            }
            TokenKind::Call => {
                let span = self.bump().span;
                let (first, _) = self.expect_ident()?;
                let target = if matches!(self.peek().kind, TokenKind::ColonColon) {
                    self.bump();
                    let (second, _) = self.expect_ident()?;
                    format!("{first}::{second}")
                } else {
                    first
                };
                let args = self.parse_arg_list()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Call { target, args, span })
            }
            TokenKind::Fail => {
                let span = self.bump().span;
                let reason = self.parse_expr()?;
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Fail { reason, span })
            }
            TokenKind::Return => {
                let span = self.bump().span;
                let value = if matches!(self.peek().kind, TokenKind::Newline) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(TokenKind::Newline)?;
                Ok(Stmt::Return { value, span })
            }
            _ => {
                let expr = self.parse_expr()?;
                if matches!(self.peek().kind, TokenKind::Eq) {
                    let span = expr.span();
                    self.bump();
                    let value = self.parse_expr()?;
                    self.expect(TokenKind::Newline)?;
                    Ok(Stmt::Assign { target: expr, value, span })
                } else {
                    let span = expr.span();
                    self.expect(TokenKind::Newline)?;
                    Ok(Stmt::Expr { expr, span })
                }
            }
        }
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let span = self.expect(TokenKind::If)?.span;
        let cond = self.parse_expr()?;
        self.expect(TokenKind::Newline)?;
        let then_body = self.parse_stmt_block()?;
        let else_body = if matches!(self.peek().kind, TokenKind::Else) {
            self.bump();
            if matches!(self.peek().kind, TokenKind::If) {
                vec![self.parse_if_stmt()?]
            } else {
                self.expect(TokenKind::Newline)?;
                self.parse_stmt_block()?
            }
        } else {
            Vec::new()
        };
        Ok(Stmt::If { cond, then_body, else_body, span })
    }

    fn parse_param_list(&mut self) -> Result<Vec<Param>, Diagnostic> {
        self.expect(TokenKind::LParen)?;
        let mut params = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen) {
            params.push(self.parse_param()?);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        Ok(params)
    }

    fn parse_param(&mut self) -> Result<Param, Diagnostic> {
        let (name, span) = self.expect_ident()?;
        self.expect(TokenKind::Colon)?;
        let is_mut = if matches!(self.peek().kind, TokenKind::Mut) {
            self.bump();
            true
        } else {
            false
        };
        let ty = self.parse_type()?;
        Ok(Param { name, is_mut, ty, span })
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Expr>, Diagnostic> {
        self.expect(TokenKind::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek().kind, TokenKind::RParen) {
            args.push(self.parse_expr()?);
            if matches!(self.peek().kind, TokenKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokenKind::RParen)?;
        Ok(args)
    }

    fn parse_type(&mut self) -> Result<TypeExpr, Diagnostic> {
        let (name, span) = self.expect_ident()?;
        let mut args = Vec::new();
        let mut decimals = None;
        if matches!(self.peek().kind, TokenKind::Lt) {
            self.bump();
            while !matches!(self.peek().kind, TokenKind::Gt) {
                if let TokenKind::Int(n) = self.peek().kind.clone() {
                    self.bump();
                    args.push(TypeExpr { name: n, args: Vec::new(), decimals: None, span });
                } else if let TokenKind::Ident(k) = self.peek().kind.clone() {
                    if k == "decimals" {
                        let d_span = self.bump().span;
                        if decimals.is_some() {
                            return Err(self.err("duplicate 'decimals' specifier", d_span));
                        }
                        self.expect(TokenKind::Colon)?;
                        let tok = self.bump();
                        match tok.kind {
                            TokenKind::Int(d) => {
                                let val = d.parse::<u8>().map_err(|_| {
                                    self.err(
                                        format!("invalid decimals '{}': expected 0..=255", d),
                                        tok.span,
                                    )
                                })?;
                                decimals = Some(val);
                            }
                            other => {
                                return Err(self.err(
                                    format!("expected integer literal for decimals, found {:?}", other),
                                    tok.span,
                                ));
                            }
                        }
                    } else {
                        args.push(self.parse_type()?);
                    }
                } else {
                    args.push(self.parse_type()?);
                }
                if matches!(self.peek().kind, TokenKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokenKind::Gt)?;
        }
        Ok(TypeExpr { name, args, decimals, span })
    }

    fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_and()?;
        while matches!(self.peek().kind, TokenKind::Or) {
            self.bump();
            let right = self.parse_and()?;
            let span = Span { start: left.span().start, end: right.span().end };
            left = Expr::Binary { op: BinOp::Or, left: Box::new(left), right: Box::new(right), span };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_cmp()?;
        while matches!(self.peek().kind, TokenKind::And) {
            self.bump();
            let right = self.parse_cmp()?;
            let span = Span { start: left.span().start, end: right.span().end };
            left = Expr::Binary { op: BinOp::And, left: Box::new(left), right: Box::new(right), span };
        }
        Ok(left)
    }

    fn parse_cmp(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_add()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::EqEq => BinOp::Eq,
                TokenKind::NotEq => BinOp::NotEq,
                TokenKind::Lt => BinOp::Lt,
                TokenKind::LtEq => BinOp::LtEq,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::GtEq => BinOp::GtEq,
                _ => break,
            };
            self.bump();
            let right = self.parse_add()?;
            let span = Span { start: left.span().start, end: right.span().end };
            left = Expr::Binary { op, left: Box::new(left), right: Box::new(right), span };
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_mul()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.bump();
            let right = self.parse_mul()?;
            let span = Span { start: left.span().start, end: right.span().end };
            left = Expr::Binary { op, left: Box::new(left), right: Box::new(right), span };
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek().kind {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Rem,
                _ => break,
            };
            self.bump();
            let right = self.parse_unary()?;
            let span = Span { start: left.span().start, end: right.span().end };
            left = Expr::Binary { op, left: Box::new(left), right: Box::new(right), span };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, Diagnostic> {
        if matches!(self.peek().kind, TokenKind::Not) {
            let span = self.bump().span;
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner), span));
        }
        if matches!(self.peek().kind, TokenKind::Minus) {
            let span = self.bump().span;
            let inner = self.parse_unary()?;
            let full_span = Span { start: span.start, end: inner.span().end };
            return Ok(Expr::Binary {
                op: BinOp::Sub,
                left: Box::new(Expr::Int("0".into(), span)),
                right: Box::new(inner),
                span: full_span,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        loop {
            if matches!(self.peek().kind, TokenKind::Dot) {
                self.bump();
                let (field, fspan) = self.expect_ident()?;
                let span = Span { start: expr.span().start, end: fspan.end };
                expr = Expr::FieldAccess { base: Box::new(expr), field, span };
            } else if matches!(self.peek().kind, TokenKind::LBracket) {
                self.bump();
                let index = self.parse_expr()?;
                let rspan = self.expect(TokenKind::RBracket)?.span;
                let span = Span { start: expr.span().start, end: rspan.end };
                expr = Expr::Index { base: Box::new(expr), index: Box::new(index), span };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_ident_or_call(&mut self, name: String, span: Span) -> Result<Expr, Diagnostic> {
        if matches!(self.peek().kind, TokenKind::LParen) {
            let args = self.parse_arg_list()?;
            Ok(Expr::Call { name, args, span })
        } else {
            Ok(Expr::Ident(name, span))
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        let tok = self.bump();
        match tok.kind {
            TokenKind::Ident(name) => self.parse_ident_or_call(name, tok.span),
            TokenKind::Version => self.parse_ident_or_call("version".into(), tok.span),
            TokenKind::Role => self.parse_ident_or_call("role".into(), tok.span),
            TokenKind::Seed => self.parse_ident_or_call("seed".into(), tok.span),
            TokenKind::Error => self.parse_ident_or_call("error".into(), tok.span),
            TokenKind::Caller => Ok(Expr::Caller(tok.span)),
            TokenKind::Owner => Ok(Expr::Owner(tok.span)),
            TokenKind::Int(v) => Ok(Expr::Int(v, tok.span)),
            TokenKind::Decimal(v) => Ok(Expr::Decimal(v, tok.span)),
            TokenKind::Str(v) => Ok(Expr::Str(v, tok.span)),
            TokenKind::Hex(v) => Ok(Expr::Hex(v, tok.span)),
            TokenKind::True => Ok(Expr::Bool(true, tok.span)),
            TokenKind::False => Ok(Expr::Bool(false, tok.span)),
            TokenKind::Old => {
                self.expect(TokenKind::LParen)?;
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen)?;
                Ok(Expr::Old(Box::new(inner), tok.span))
            }
            TokenKind::LParen => {
                let inner = self.parse_expr()?;
                self.expect(TokenKind::RParen)?;
                Ok(inner)
            }
            TokenKind::LBrace => {
                let mut entries = Vec::new();
                while matches!(self.peek().kind, TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent) {
                    self.bump();
                }
                while !matches!(self.peek().kind, TokenKind::RBrace | TokenKind::Eof) {
                    let key = self.parse_expr()?;
                    self.expect(TokenKind::Colon)?;
                    let val = self.parse_expr()?;
                    entries.push((key, val));
                    while matches!(self.peek().kind, TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent) {
                        self.bump();
                    }
                    if matches!(self.peek().kind, TokenKind::Comma) {
                        self.bump();
                        while matches!(self.peek().kind, TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent) {
                            self.bump();
                        }
                    } else {
                        break;
                    }
                }
                let rspan = self.expect(TokenKind::RBrace)?.span;
                Ok(Expr::DictLiteral {
                    entries,
                    span: Span { start: tok.span.start, end: rspan.end },
                })
            }
            other => Err(self.err(format!("unexpected expression token: {:?}", other), tok.span)),
        }
    }
}

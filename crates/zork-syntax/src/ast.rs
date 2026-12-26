use zork_diagnostics::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub imports: Vec<String>,
    pub interfaces: Vec<InterfaceDecl>,
    pub contracts: Vec<Contract>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceDecl {
    pub name: String,
    pub methods: Vec<InterfaceMethod>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceMethod {
    pub name: String,
    pub is_view: bool,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    pub name: String,
    pub version: Option<u64>,
    pub upgradeable: Option<Expr>,
    pub implements: Vec<String>,
    pub items: Vec<ContractItem>,
    pub span: Span,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContractItem {
    Const(ConstDecl),
    Role(RoleDecl),
    Enum(EnumDecl),
    Entity(EntityDecl),
    Resource(ResourceDecl),
    Struct(StructDecl),
    Event(EventDecl),
    Error(ErrorDecl),
    Invariant(InvariantDecl),
    Init(InitDecl),
    Action(ActionDecl),
    View(ViewDecl),
    Helper(HelperDecl),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDecl {
    pub name: String,
    pub target: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumDecl {
    pub name: String,
    pub variants: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstDecl {
    pub name: String,
    pub ty: TypeExpr,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityDecl {
    pub name: String,
    pub is_singleton: bool,
    pub seeds: Vec<Expr>,
    pub fields: Vec<Field>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDecl {
    pub name: String,
    pub fields: Vec<Field>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructDecl {
    pub name: String,
    pub fields: Vec<Field>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: TypeExpr,
    pub default: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub is_mut: bool,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub indexed: Vec<bool>,
    pub span: Span,
}

impl EventDecl {
    pub fn is_indexed(&self, idx: usize) -> bool {
        self.indexed.get(idx).copied().unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorDecl {
    pub name: String,
    pub message: Option<String>,
    pub params: Vec<Param>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvariantDecl {
    pub name: String,
    pub condition: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitDecl {
    pub params: Vec<Param>,
    pub requires: Vec<RequireClause>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionDecl {
    pub name: String,
    pub is_payable: bool,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeExpr>,
    pub by: Option<AuthClause>,
    pub automated: Option<AutomationClause>,
    pub requires: Vec<RequireClause>,
    pub body: Vec<Stmt>,
    pub ensures: Vec<Expr>,
    pub emits: Vec<EmitClause>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub ret_ty: TypeExpr,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub ret_ty: Option<TypeExpr>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthClause {
    Caller,
    Anyone,
    Owner,
    Expr(Expr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomationClause {
    pub interval: Expr,
    pub condition: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequireClause {
    pub condition: Expr,
    pub error: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmitClause {
    pub event_name: String,
    pub args: Vec<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeExpr {
    pub name: String,
    pub args: Vec<TypeExpr>,
    pub decimals: Option<u8>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    Let {
        name: String,
        is_mut: bool,
        value: Expr,
        span: Span,
    },
    Assign {
        target: Expr,
        value: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    For {
        var: String,
        iter: Expr,
        body: Vec<Stmt>,
        span: Span,
    },
    Transfer {
        amount: Expr,
        from: Expr,
        to: Expr,
        span: Span,
    },
    Mint {
        amount: Expr,
        to: Expr,
        span: Span,
    },
    Burn {
        amount: Expr,
        from: Expr,
        span: Span,
    },
    Create {
        type_name: String,
        fields: Vec<(String, Expr)>,
        span: Span,
    },
    Destroy {
        target: Expr,
        span: Span,
    },
    Call {
        target: String,
        args: Vec<Expr>,
        span: Span,
    },
    Fail {
        reason: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Ident(String, Span),
    Caller(Span),
    Owner(Span),
    Int(String, Span),
    Decimal(String, Span),
    Str(String, Span),
    Bool(bool, Span),
    Hex(String, Span),
    FieldAccess {
        base: Box<Expr>,
        field: String,
        span: Span,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
        span: Span,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
    Not(Box<Expr>, Span),
    Old(Box<Expr>, Span),
    Call {
        name: String,
        args: Vec<Expr>,
        span: Span,
    },
    DictLiteral {
        entries: Vec<(Expr, Expr)>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::Ident(_, s)
            | Expr::Caller(s)
            | Expr::Owner(s)
            | Expr::Int(_, s)
            | Expr::Decimal(_, s)
            | Expr::Str(_, s)
            | Expr::Bool(_, s)
            | Expr::Hex(_, s)
            | Expr::FieldAccess { span: s, .. }
            | Expr::Index { span: s, .. }
            | Expr::Binary { span: s, .. }
            | Expr::Not(_, s)
            | Expr::Old(_, s)
            | Expr::Call { span: s, .. }
            | Expr::DictLiteral { span: s, .. } => *s,
        }
    }
}

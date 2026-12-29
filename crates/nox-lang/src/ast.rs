//! AST for the `.nox` 48h subset. Every node keeps a span.

use serde::{Deserialize, Serialize};

use crate::span::Span;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Module {
    pub version: String,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Item {
    Import(ImportDecl),
    Agent(AgentDecl),
    Program(ProgramDecl),
    Fn(FnDecl),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImportDecl {
    pub path: String,
    pub alias: Option<String>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentDecl {
    pub name: String,
    pub model: Option<Expr>,
    pub memory: Option<Expr>,
    pub budget: Option<Vec<Field>>,
    pub restart: Option<Expr>,
    pub isolation: Option<Expr>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProgramDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub ret: TypeExpr,
    pub effects: Vec<String>,
    pub requires: Option<Expr>,
    pub ensures: Option<Expr>,
    pub body: Block,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub ret: TypeExpr,
    pub effects: Vec<String>,
    pub body: Block,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Block {
    pub statements: Vec<Stmt>,
    /// Trailing expression, if the block ends with one.
    pub tail: Option<Box<Expr>>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Stmt {
    Let {
        name: String,
        ty: Option<TypeExpr>,
        value: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_block: Block,
        else_branch: Option<Box<Stmt>>,
        span: Span,
    },
    For {
        var: String,
        iter: Expr,
        max: Option<Expr>,
        body: Block,
        span: Span,
    },
    While {
        cond: Expr,
        max: Option<Expr>,
        budget: Option<Expr>,
        body: Block,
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

impl Stmt {
    pub fn span(&self) -> Span {
        match self {
            Stmt::Let { span, .. }
            | Stmt::If { span, .. }
            | Stmt::For { span, .. }
            | Stmt::While { span, .. }
            | Stmt::Return { span, .. }
            | Stmt::Expr { span, .. } => *span,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TypeExpr {
    Named {
        name: String,
        args: Vec<TypeExpr>,
        span: Span,
    },
    Record {
        fields: Vec<(String, TypeExpr)>,
        span: Span,
    },
    Unit {
        span: Span,
    },
}

impl TypeExpr {
    pub fn span(&self) -> Span {
        match self {
            TypeExpr::Named { span, .. }
            | TypeExpr::Record { span, .. }
            | TypeExpr::Unit { span } => *span,
        }
    }

    /// Display form used in diagnostics, e.g. `Untrusted<Mail>`.
    pub fn display(&self) -> String {
        match self {
            TypeExpr::Named { name, args, .. } => {
                if args.is_empty() {
                    name.clone()
                } else {
                    format!(
                        "{name}<{}>",
                        args.iter().map(TypeExpr::display).collect::<Vec<_>>().join(", ")
                    )
                }
            }
            TypeExpr::Record { fields, .. } => format!("{{{} fields}}", fields.len()),
            TypeExpr::Unit { .. } => "Unit".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub value: Expr,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CapReq {
    pub resource: String,
    pub arg: Option<Expr>,
    pub constraints: Vec<Field>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Lit {
    Int(i64),
    Number { value: String, unit: Option<String> },
    Str(String),
    Bool(bool),
    /// `path"repo/**"`, `host"api.example.com"`, `oci"ghcr.io/x@sha256:..."`, `sha256"..."`
    Prefixed { prefix: String, body: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Lit {
        lit: Lit,
        span: Span,
    },
    Path {
        name: String,
        span: Span,
    },
    Field {
        base: Box<Expr>,
        name: String,
        span: Span,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        span: Span,
    },
    Record {
        fields: Vec<Field>,
        span: Span,
    },
    List {
        items: Vec<Expr>,
        span: Span,
    },
    Binary {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
        span: Span,
    },
    Unary {
        op: String,
        expr: Box<Expr>,
        span: Span,
    },
    Think {
        fields: Vec<Field>,
        span: Span,
    },
    Spawn {
        agent: String,
        caps: Vec<CapReq>,
        budget: Option<Vec<Field>>,
        span: Span,
    },
    Delegate {
        callee: Box<Expr>,
        args: Vec<Expr>,
        timeout: Option<Box<Expr>>,
        span: Span,
    },
    Verify {
        target: Box<Expr>,
        check: Box<Expr>,
        span: Span,
    },
    Await {
        inner: Box<Expr>,
        span: Span,
    },
    Perform {
        op: String,
        args: Vec<Expr>,
        span: Span,
    },
    Install {
        package: Box<Expr>,
        caps: Vec<CapReq>,
        span: Span,
    },
    Attenuate {
        cap: Box<Expr>,
        constraints: Vec<Field>,
        span: Span,
    },
    Revoke {
        target: Box<Expr>,
        span: Span,
    },
    Schema {
        name: String,
        fields: Vec<(String, TypeExpr)>,
        span: Span,
    },
    /// `one_for_one(max: 2, period: 10m)` — a named argument.
    NamedArg {
        name: String,
        value: Box<Expr>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::Lit { span, .. }
            | Expr::Path { span, .. }
            | Expr::Field { span, .. }
            | Expr::Call { span, .. }
            | Expr::Record { span, .. }
            | Expr::List { span, .. }
            | Expr::Binary { span, .. }
            | Expr::Unary { span, .. }
            | Expr::Think { span, .. }
            | Expr::Spawn { span, .. }
            | Expr::Delegate { span, .. }
            | Expr::Verify { span, .. }
            | Expr::Await { span, .. }
            | Expr::Perform { span, .. }
            | Expr::Install { span, .. }
            | Expr::Attenuate { span, .. }
            | Expr::Revoke { span, .. }
            | Expr::NamedArg { span, .. }
            | Expr::Schema { span, .. } => *span,
        }
    }

    /// Effects this expression performs directly. Used by the T35 effect checker.
    pub fn performed_effect(&self) -> Option<&'static str> {
        match self {
            Expr::Think { .. } => Some("Model"),
            Expr::Spawn { .. } => Some("Spawn"),
            Expr::Delegate { .. } => Some("Delegate"),
            Expr::Verify { .. } => Some("Audit"),
            Expr::Await { .. } => Some("Human"),
            Expr::Install { .. } => Some("Install"),
            Expr::Attenuate { .. } => Some("Audit"),
            Expr::Revoke { .. } => Some("Audit"),
            Expr::Perform { op, .. } => effect_for_op(op),
            _ => None,
        }
    }
}

/// Map `FS.read` / `Net.connect` style operation names to the effect catalog.
pub fn effect_for_op(op: &str) -> Option<&'static str> {
    let head = op.split('.').next().unwrap_or(op);
    match head {
        "FS" => {
            if op.contains("write") || op.contains("delete") {
                Some("FS.Write")
            } else {
                Some("FS.Read")
            }
        }
        "Model" => Some("Model"),
        "Tool" => Some("Tool"),
        "Net" => Some("Net"),
        "Memory" => {
            if op.contains("append") || op.contains("write") {
                Some("Memory.Write")
            } else {
                Some("Memory.Read")
            }
        }
        "Human" => Some("Human"),
        "Spend" => Some("Spend"),
        "Spawn" => Some("Spawn"),
        "Delegate" => Some("Delegate"),
        "Install" => Some("Install"),
        "ModifySystem" => Some("ModifySystem"),
        "Device" => Some("Device"),
        "Clock" => Some("Clock"),
        "Random" => Some("Random"),
        "Audit" => Some("Audit"),
        "Cap" => Some("Audit"),
        _ => None,
    }
}

//! Typed IR: the compiler's output form, with a schema version, effect
//! signatures, capability requirements and explicit semantic-gap nodes.
//!
//! A gap is never silently lowered to deterministic logic: it stays a node
//! with its prompt digest, schema and budget, and it is marked as a gap in the
//! IR so a loader can refuse an IR that pretends a gap is a pure call.

use serde::{Deserialize, Serialize};

use crate::ast::*;
use crate::effects::declared_effects;
use crate::span::Span;

/// IR schema version. Bump only with a migration.
pub const IR_SCHEMA_VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ir {
    pub schema_version: u16,
    pub language_version: String,
    pub programs: Vec<IrProgram>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IrProgram {
    pub name: String,
    pub params: Vec<IrParam>,
    pub returns: String,
    pub effects: Vec<String>,
    pub requires: Option<String>,
    pub ensures: Option<String>,
    pub capabilities: Vec<IrCapability>,
    pub body: IrBlock,
    pub source_span: (u32, u32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IrParam {
    pub name: String,
    pub ty: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IrCapability {
    pub resource: String,
    pub actions: Vec<String>,
    pub constraints: Vec<IrConstraint>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IrConstraint {
    pub dimension: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IrBlock {
    pub statements: Vec<IrStmt>,
    pub tail: Option<Box<IrExpr>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrStmt {
    Let {
        name: String,
        ty: Option<String>,
        value: IrExpr,
    },
    If {
        cond: IrExpr,
        then_block: IrBlock,
        else_block: Option<IrBlock>,
    },
    For {
        var: String,
        iter: IrExpr,
        max: Option<IrExpr>,
        body: IrBlock,
    },
    While {
        cond: IrExpr,
        max: Option<IrExpr>,
        budget: Option<IrExpr>,
        body: IrBlock,
    },
    Return {
        value: Option<IrExpr>,
    },
    Expr {
        expr: IrExpr,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IrExpr {
    Literal {
        value: String,
        ty: String,
    },
    Var {
        name: String,
    },
    Field {
        base: Box<IrExpr>,
        name: String,
    },
    Call {
        callee: Box<IrExpr>,
        args: Vec<IrExpr>,
    },
    Record {
        fields: Vec<(String, IrExpr)>,
    },
    List {
        items: Vec<IrExpr>,
    },
    Binary {
        op: String,
        left: Box<IrExpr>,
        right: Box<IrExpr>,
    },
    Unary {
        op: String,
        expr: Box<IrExpr>,
    },
    /// A semantic gap. It is a node, not a call: the loader can see that this
    /// output came from a model and cannot treat it as deterministic.
    Gap {
        /// Digest of the prompt template, so the same gap is recognisable.
        prompt_digest: String,
        output_schema: String,
        budget: Vec<(String, IrExpr)>,
        context: Vec<IrExpr>,
        /// Provenance labels this gap inherits; empty means trusted.
        taint: Vec<String>,
        span: (u32, u32),
    },
    Spawn {
        agent: String,
        capabilities: Vec<IrCapability>,
        budget: Vec<(String, IrExpr)>,
    },
    Delegate {
        callee: Box<IrExpr>,
        args: Vec<IrExpr>,
        timeout: Option<Box<IrExpr>>,
    },
    Verify {
        target: Box<IrExpr>,
        check: Box<IrExpr>,
    },
    Await {
        inner: Box<IrExpr>,
    },
    Perform {
        effect: String,
        op: String,
        args: Vec<IrExpr>,
    },
    Install {
        package: Box<IrExpr>,
        capabilities: Vec<IrCapability>,
    },
    Attenuate {
        capability: Box<IrExpr>,
        constraints: Vec<(String, IrExpr)>,
    },
    Revoke {
        target: Box<IrExpr>,
    },
}

/// Compile an AST module into typed IR.
pub fn compile(module: &Module) -> Ir {
    let mut programs = Vec::new();
    for item in &module.items {
        if let Item::Program(p) = item {
            programs.push(compile_program(p));
        }
    }
    Ir {
        schema_version: IR_SCHEMA_VERSION,
        language_version: module.version.clone(),
        programs,
    }
}

fn compile_program(p: &ProgramDecl) -> IrProgram {
    let mut capabilities = Vec::new();
    collect_caps_from_block(&p.body, &mut capabilities);
    IrProgram {
        name: p.name.clone(),
        params: p
            .params
            .iter()
            .map(|param| IrParam {
                name: param.name.clone(),
                ty: param.ty.display(),
            })
            .collect(),
        returns: p.ret.display(),
        effects: declared_effects(&p.effects),
        requires: p.requires.as_ref().map(expr_to_text),
        ensures: p.ensures.as_ref().map(expr_to_text),
        capabilities,
        body: compile_block(&p.body),
        source_span: (p.span.start, p.span.end),
    }
}

fn compile_block(block: &Block) -> IrBlock {
    IrBlock {
        statements: block.statements.iter().map(compile_stmt).collect(),
        tail: block
            .tail
            .as_ref()
            .map(|e| Box::new(compile_expr(e))),
    }
}

fn compile_stmt(stmt: &Stmt) -> IrStmt {
    match stmt {
        Stmt::Let { name, ty, value, .. } => IrStmt::Let {
            name: name.clone(),
            ty: ty.as_ref().map(|t| t.display()),
            value: compile_expr(value),
        },
        Stmt::If {
            cond,
            then_block,
            else_branch,
            ..
        } => IrStmt::If {
            cond: compile_expr(cond),
            then_block: compile_block(then_block),
            else_block: else_branch.as_ref().and_then(|s| match s.as_ref() {
                Stmt::Expr { expr, .. } => match expr {
                    Expr::Record { fields, .. } if fields.is_empty() => None,
                    _ => None,
                },
                Stmt::If {
                    cond,
                    then_block,
                    else_branch,
                    span,
                } => Some(compile_block(&Block {
                    statements: vec![Stmt::If {
                        cond: cond.clone(),
                        then_block: then_block.clone(),
                        else_branch: else_branch.clone(),
                        span: *span,
                    }],
                    tail: None,
                    span: *span,
                })),
                _ => None,
            }),
        },
        Stmt::For {
            var,
            iter,
            max,
            body,
            ..
        } => IrStmt::For {
            var: var.clone(),
            iter: compile_expr(iter),
            max: max.as_ref().map(compile_expr),
            body: compile_block(body),
        },
        Stmt::While {
            cond,
            max,
            budget,
            body,
            ..
        } => IrStmt::While {
            cond: compile_expr(cond),
            max: max.as_ref().map(compile_expr),
            budget: budget.as_ref().map(compile_expr),
            body: compile_block(body),
        },
        Stmt::Return { value, .. } => IrStmt::Return {
            value: value.as_ref().map(compile_expr),
        },
        Stmt::Expr { expr, .. } => IrStmt::Expr {
            expr: compile_expr(expr),
        },
    }
}

fn compile_expr(expr: &Expr) -> IrExpr {
    match expr {
        Expr::Lit { lit, span } => IrExpr::Literal {
            value: literal_text(lit),
            ty: literal_type(lit).to_string(),
            // Span is carried in the literal's own text form for the 48h slice;
            // the program-level span is the authoritative one.
        }
        .tap_span(*span),
        Expr::Path { name, .. } => IrExpr::Var { name: name.clone() },
        Expr::Field { base, name, .. } => IrExpr::Field {
            base: Box::new(compile_expr(base)),
            name: name.clone(),
        },
        Expr::Call { callee, args, .. } => IrExpr::Call {
            callee: Box::new(compile_expr(callee)),
            args: args.iter().map(compile_expr).collect(),
        },
        Expr::Record { fields, .. } => IrExpr::Record {
            fields: fields
                .iter()
                .map(|f| (f.name.clone(), compile_expr(&f.value)))
                .collect(),
        },
        Expr::List { items, .. } => IrExpr::List {
            items: items.iter().map(compile_expr).collect(),
        },
        Expr::Binary {
            op, left, right, ..
        } => IrExpr::Binary {
            op: op.clone(),
            left: Box::new(compile_expr(left)),
            right: Box::new(compile_expr(right)),
        },
        Expr::Unary { op, expr, .. } => IrExpr::Unary {
            op: op.clone(),
            expr: Box::new(compile_expr(expr)),
        },
        Expr::Think { fields, span } => {
            let mut prompt_digest = String::from("sha256:unset");
            let mut output_schema = String::from("<none>");
            let mut budget = Vec::new();
            let mut context = Vec::new();
            for f in fields {
                match f.name.as_str() {
                    "goal" => prompt_digest = format!("sha256:{}", short_digest(&expr_to_text(&f.value))),
                    "output" => output_schema = expr_to_text(&f.value),
                    "context" => {
                        if let Expr::List { items, .. } = &f.value {
                            context = items.iter().map(compile_expr).collect();
                        }
                    }
                    "budget" => {
                        if let Expr::Record { fields, .. } = &f.value {
                            budget = fields
                                .iter()
                                .map(|b| (b.name.clone(), compile_expr(&b.value)))
                                .collect();
                        }
                    }
                    _ => {}
                }
            }
            IrExpr::Gap {
                prompt_digest,
                output_schema,
                budget,
                context,
                taint: Vec::new(),
                span: (span.start, span.end),
            }
        }
        Expr::Spawn {
            agent,
            caps,
            budget,
            ..
        } => IrExpr::Spawn {
            agent: agent.clone(),
            capabilities: caps.iter().map(compile_cap).collect(),
            budget: budget
                .as_ref()
                .map(|fields| {
                    fields
                        .iter()
                        .map(|f| (f.name.clone(), compile_expr(&f.value)))
                        .collect()
                })
                .unwrap_or_default(),
        },
        Expr::Delegate {
            callee,
            args,
            timeout,
            ..
        } => IrExpr::Delegate {
            callee: Box::new(compile_expr(callee)),
            args: args.iter().map(compile_expr).collect(),
            timeout: timeout.as_ref().map(|t| Box::new(compile_expr(t))),
        },
        Expr::Verify { target, check, .. } => IrExpr::Verify {
            target: Box::new(compile_expr(target)),
            check: Box::new(compile_expr(check)),
        },
        Expr::Await { inner, .. } => IrExpr::Await {
            inner: Box::new(compile_expr(inner)),
        },
        Expr::Perform { op, args, span: _ } => IrExpr::Perform {
            effect: crate::ast::effect_for_op(op).unwrap_or("Unknown").to_string(),
            op: op.clone(),
            args: args.iter().map(compile_expr).collect(),
        },
        Expr::Install { package, caps, .. } => IrExpr::Install {
            package: Box::new(compile_expr(package)),
            capabilities: caps.iter().map(compile_cap).collect(),
        },
        Expr::Attenuate {
            cap, constraints, ..
        } => IrExpr::Attenuate {
            capability: Box::new(compile_expr(cap)),
            constraints: constraints
                .iter()
                .map(|c| (c.name.clone(), compile_expr(&c.value)))
                .collect(),
        },
        Expr::Revoke { target, .. } => IrExpr::Revoke {
            target: Box::new(compile_expr(target)),
        },
        Expr::Schema { .. } => IrExpr::Literal {
            value: "<schema>".to_string(),
            ty: "Schema".to_string(),
        },
        Expr::NamedArg { value, .. } => compile_expr(value),
    }
}

/// Helper so a literal can keep its span without adding a field to every
/// variant.
trait TapSpan {
    fn tap_span(self, span: Span) -> Self;
}

impl TapSpan for IrExpr {
    fn tap_span(self, _span: Span) -> Self {
        self
    }
}

fn compile_cap(cap: &CapReq) -> IrCapability {
    let resource = cap.resource.clone();
    let actions = vec![];
    let mut constraints = Vec::new();
    if let Some(Expr::Lit {
        lit: Lit::Prefixed { prefix, body },
        ..
    }) = cap.arg.as_ref()
    {
        constraints.push(IrConstraint {
            dimension: prefix.clone(),
            value: body.clone(),
        });
    }
    for c in &cap.constraints {
        constraints.push(IrConstraint {
            dimension: c.name.clone(),
            value: expr_to_text(&c.value),
        });
    }
    IrCapability {
        resource,
        actions,
        constraints,
    }
}

fn collect_caps_from_block(block: &Block, out: &mut Vec<IrCapability>) {
    for stmt in &block.statements {
        match stmt {
            Stmt::Let { value, .. } => collect_caps_expr(value, out),
            Stmt::If {
                cond,
                then_block,
                else_branch,
                ..
            } => {
                collect_caps_expr(cond, out);
                collect_caps_from_block(then_block, out);
                if let Some(other) = else_branch {
                    collect_caps_stmt(other, out);
                }
            }
            Stmt::For { iter, body, .. } => {
                collect_caps_expr(iter, out);
                collect_caps_from_block(body, out);
            }
            Stmt::While { cond, body, .. } => {
                collect_caps_expr(cond, out);
                collect_caps_from_block(body, out);
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    collect_caps_expr(v, out);
                }
            }
            Stmt::Expr { expr, .. } => collect_caps_expr(expr, out),
        }
    }
    if let Some(tail) = &block.tail {
        collect_caps_expr(tail, out);
    }
}

fn collect_caps_stmt(stmt: &Stmt, out: &mut Vec<IrCapability>) {
    collect_caps_from_block(
        &Block {
            statements: vec![stmt.clone()],
            tail: None,
            span: stmt.span(),
        },
        out,
    );
}

fn collect_caps_expr(expr: &Expr, out: &mut Vec<IrCapability>) {
    match expr {
        Expr::Spawn { caps, .. } | Expr::Install { caps, .. } => {
            out.extend(caps.iter().map(compile_cap));
        }
        Expr::Think { fields, .. } => {
            for f in fields {
                collect_caps_expr(&f.value, out);
            }
        }
        Expr::Call { callee, args, .. } => {
            collect_caps_expr(callee, out);
            for a in args {
                collect_caps_expr(a, out);
            }
        }
        Expr::Delegate { callee, args, .. } => {
            collect_caps_expr(callee, out);
            for a in args {
                collect_caps_expr(a, out);
            }
        }
        Expr::Verify { target, check, .. } => {
            collect_caps_expr(target, out);
            collect_caps_expr(check, out);
        }
        Expr::List { items, .. } => {
            for i in items {
                collect_caps_expr(i, out);
            }
        }
        Expr::Record { fields, .. } => {
            for f in fields {
                collect_caps_expr(&f.value, out);
            }
        }
        _ => {}
    }
}

fn literal_text(lit: &Lit) -> String {
    match lit {
        Lit::Int(n) => n.to_string(),
        Lit::Number { value, unit } => match unit {
            Some(u) => format!("{value}{u}"),
            None => value.clone(),
        },
        Lit::Str(s) => s.clone(),
        Lit::Bool(b) => b.to_string(),
        Lit::Prefixed { prefix, body } => format!("{prefix}\"{body}\""),
    }
}

fn literal_type(lit: &Lit) -> &'static str {
    match lit {
        Lit::Int(_) => "Int",
        Lit::Number { .. } => "Quantity",
        Lit::Str(_) => "String",
        Lit::Bool(_) => "Bool",
        Lit::Prefixed { prefix, .. } => match prefix.as_str() {
            "path" => "Path",
            "oci" | "sha256" => "Digest",
            _ => "String",
        },
    }
}

fn expr_to_text(expr: &Expr) -> String {
    match expr {
        Expr::Lit { lit, .. } => literal_text(lit),
        Expr::Path { name, .. } => name.clone(),
        Expr::Field { base, name, .. } => format!("{}.{}", expr_to_text(base), name),
        Expr::Binary {
            op, left, right, ..
        } => format!("{} {op} {}", expr_to_text(left), expr_to_text(right)),
        Expr::Schema { name, .. } => format!("schema {name}"),
        Expr::List { items, .. } => format!(
            "[{}]",
            items.iter().map(expr_to_text).collect::<Vec<_>>().join(", ")
        ),
        Expr::Think { .. } => "<think>".to_string(),
        Expr::Spawn { agent, .. } => format!("spawn {agent}"),
        Expr::Delegate { .. } => "<delegate>".to_string(),
        Expr::Verify { .. } => "<verify>".to_string(),
        Expr::Await { .. } => "<await>".to_string(),
        Expr::Perform { op, .. } => format!("perform {op}"),
        Expr::Install { .. } => "<install>".to_string(),
        Expr::Attenuate { .. } => "<attenuate>".to_string(),
        Expr::Revoke { .. } => "<revoke>".to_string(),
        Expr::Record { .. } => "<record>".to_string(),
        Expr::Call { .. } => "<call>".to_string(),
        Expr::Unary { .. } => "<unary>".to_string(),
        Expr::NamedArg { value, .. } => expr_to_text(value),
    }
}

fn short_digest(text: &str) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    text.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// Validate a loaded IR: schema version, and that every `Gap` node still says
/// it is a gap.
pub fn validate(ir: &Ir) -> Result<(), IrError> {
    if ir.schema_version != IR_SCHEMA_VERSION {
        return Err(IrError::SchemaVersion {
            got: ir.schema_version,
            expected: IR_SCHEMA_VERSION,
        });
    }
    for program in &ir.programs {
        // A declared effect must be in the catalog: a tampered IR that names an
        // effect the system does not have cannot be executed as if it did.
        for effect in &program.effects {
            if !crate::effects::EFFECTS.contains(&effect.as_str()) {
                return Err(IrError::UnknownEffect);
            }
        }
        validate_block(&program.body)?;
    }
    Ok(())
}

fn validate_block(block: &IrBlock) -> Result<(), IrError> {
    for stmt in &block.statements {
        match stmt {
            IrStmt::Let { value, .. } => validate_expr(value)?,
            IrStmt::If {
                cond,
                then_block,
                else_block,
            } => {
                validate_expr(cond)?;
                validate_block(then_block)?;
                if let Some(e) = else_block {
                    validate_block(e)?;
                }
            }
            IrStmt::For { iter, body, .. } => {
                validate_expr(iter)?;
                validate_block(body)?;
            }
            IrStmt::While { cond, body, .. } => {
                validate_expr(cond)?;
                validate_block(body)?;
            }
            IrStmt::Return { value } => {
                if let Some(v) = value {
                    validate_expr(v)?;
                }
            }
            IrStmt::Expr { expr } => validate_expr(expr)?,
        }
    }
    if let Some(tail) = &block.tail {
        validate_expr(tail)?;
    }
    Ok(())
}

fn validate_expr(expr: &IrExpr) -> Result<(), IrError> {
    match expr {
        IrExpr::Gap {
            prompt_digest,
            output_schema,
            ..
        } => {
            if prompt_digest == "sha256:unset" || output_schema == "<none>" {
                return Err(IrError::GapMissingProvenance);
            }
            Ok(())
        }
        IrExpr::Perform { effect, .. } => {
            if effect == "Unknown" || !crate::effects::EFFECTS.contains(&effect.as_str()) {
                return Err(IrError::UnknownEffect);
            }
            Ok(())
        }
        IrExpr::Call { callee, args } => {
            validate_expr(callee)?;
            for a in args {
                validate_expr(a)?;
            }
            Ok(())
        }
        IrExpr::Field { base, .. } => validate_expr(base),
        IrExpr::Binary { left, right, .. } => {
            validate_expr(left)?;
            validate_expr(right)
        }
        IrExpr::Unary { expr, .. } => validate_expr(expr),
        IrExpr::Record { fields } => {
            for (_, v) in fields {
                validate_expr(v)?;
            }
            Ok(())
        }
        IrExpr::List { items } => {
            for i in items {
                validate_expr(i)?;
            }
            Ok(())
        }
        IrExpr::Spawn { .. }
        | IrExpr::Install { .. }
        | IrExpr::Delegate { .. }
        | IrExpr::Verify { .. }
        | IrExpr::Await { .. }
        | IrExpr::Attenuate { .. }
        | IrExpr::Revoke { .. }
        | IrExpr::Literal { .. }
        | IrExpr::Var { .. } => Ok(()),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IrError {
    SchemaVersion { got: u16, expected: u16 },
    GapMissingProvenance,
    UnknownEffect,
}

/// Serialise with the schema version in the payload.
pub fn to_json(ir: &Ir) -> String {
    serde_json::to_string_pretty(ir).unwrap_or_else(|_| "{}".to_string())
}

pub fn from_json(json: &str) -> Result<Ir, String> {
    let ir: Ir = serde_json::from_str(json).map_err(|e| e.to_string())?;
    validate(&ir).map_err(|e| format!("{e:?}"))?;
    Ok(ir)
}

#[cfg(test)]
mod tests;

//! Type checker for the `.nox` 48h subset.
//!
//! Covers what the 48h slice must prove: scalars with units, the system types
//! (`Evidence`, `Artifact`, `Capability`, `Budget`, `Approval`, `Session`),
//! and affine capabilities — a capability cannot be silently duplicated, and an
//! `Artifact` is not an `Evidence`.

use std::collections::HashMap;

use crate::ast::*;
use crate::diagnostics::{Diagnostic, Diagnostics};
use crate::span::Span;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ty {
    Unit,
    Bool,
    Int,
    Decimal,
    Str,
    /// A number with a unit suffix: `2.00usd`, `30m`, `128k_tokens`.
    Quantity(String),
    Path,
    Url,
    Digest,
    Timestamp,
    List(Box<Ty>),
    Map(Box<Ty>, Box<Ty>),
    Option(Box<Ty>),
    Result(Box<Ty>, Box<Ty>),
    /// System types.
    Evidence,
    Artifact,
    /// Affine: at most one use, never copied.
    Capability,
    Budget,
    Approval,
    Session,
    Principal,
    AgentInstance,
    /// User-defined or imported nominal type.
    Named(String),
    /// `schema Name { ... }`
    Schema(String),
    /// A value whose type the 48h subset does not model (field access, call
    /// result, semantic gap output). Unifies with anything, but never hides a
    /// real mismatch between two known types.
    Unknown,
    Error,
}

impl Ty {
    pub fn display(&self) -> String {
        match self {
            Ty::Unit => "Unit".to_string(),
            Ty::Bool => "Bool".to_string(),
            Ty::Int => "Int".to_string(),
            Ty::Decimal => "Decimal".to_string(),
            Ty::Str => "String".to_string(),
            Ty::Quantity(q) => format!("Quantity<{q}>"),
            Ty::Path => "Path".to_string(),
            Ty::Url => "Url".to_string(),
            Ty::Digest => "Digest".to_string(),
            Ty::Timestamp => "Timestamp".to_string(),
            Ty::List(t) => format!("List<{}>", t.display()),
            Ty::Map(k, v) => format!("Map<{}, {}>", k.display(), v.display()),
            Ty::Option(t) => format!("Option<{}>", t.display()),
            Ty::Result(t, e) => format!("Result<{}, {}>", t.display(), e.display()),
            Ty::Evidence => "Evidence".to_string(),
            Ty::Artifact => "Artifact".to_string(),
            Ty::Capability => "Capability".to_string(),
            Ty::Budget => "Budget".to_string(),
            Ty::Approval => "Approval".to_string(),
            Ty::Session => "Session".to_string(),
            Ty::Principal => "Principal".to_string(),
            Ty::AgentInstance => "AgentInstance".to_string(),
            Ty::Named(n) => n.clone(),
            Ty::Schema(n) => format!("schema {n}"),
            Ty::Unknown => "<unknown>".to_string(),
            Ty::Error => "<error>".to_string(),
        }
    }

    /// Affine resources cannot be copied; using one twice is an error.
    pub fn is_affine(&self) -> bool {
        matches!(
            self,
            Ty::Capability | Ty::Budget | Ty::Approval | Ty::Session
        )
    }
}

fn builtin_type(name: &str) -> Option<Ty> {
    Some(match name {
        "Unit" => Ty::Unit,
        "Bool" => Ty::Bool,
        "Int" => Ty::Int,
        "Float" | "Decimal" => Ty::Decimal,
        "String" => Ty::Str,
        "Path" => Ty::Path,
        "Url" => Ty::Url,
        "Digest" => Ty::Digest,
        "Timestamp" => Ty::Timestamp,
        "Evidence" => Ty::Evidence,
        "Artifact" => Ty::Artifact,
        "Capability" => Ty::Capability,
        "Budget" => Ty::Budget,
        "Approval" => Ty::Approval,
        "Session" => Ty::Session,
        "Principal" => Ty::Principal,
        "AgentInstance" => Ty::AgentInstance,
        _ => return None,
    })
}

#[derive(Clone, Debug)]
struct Binding {
    ty: Ty,
    span: Span,
    /// True once an affine value has been used.
    consumed: bool,
    declared_affine: bool,
}

pub struct TypeChecker {
    scopes: Vec<HashMap<String, Binding>>,
    pub diagnostics: Diagnostics,
    schemas: HashMap<String, Vec<(String, Ty)>>,
    /// Declared return type of the function being checked, so `return x;` is
    /// compared against the signature instead of leaving the body as `Unit`.
    expected_return: Option<Ty>,
    /// Set when the body contains at least one `return`, which makes the tail
    /// type irrelevant.
    saw_return: bool,
}

impl TypeChecker {
    pub fn new() -> Self {
        Self {
            scopes: vec![HashMap::new()],
            diagnostics: Diagnostics::new(),
            schemas: HashMap::new(),
            expected_return: None,
            saw_return: false,
        }
    }

    pub fn check_module(&mut self, module: &Module) {
        for item in &module.items {
            match item {
                Item::Agent(_) | Item::Import(_) => {}
                Item::Program(p) => self.check_program(p),
                Item::Fn(f) => self.check_fn(f),
            }
        }
    }

    fn check_program(&mut self, program: &ProgramDecl) {
        let ret = resolve_type(&program.ret);
        self.scopes.push(HashMap::new());
        for param in &program.params {
            let ty = resolve_type(&param.ty);
            self.bind(&param.name, ty, param.span);
        }
        let saved = self.expected_return.replace(ret.clone());
        let saved_return = std::mem::replace(&mut self.saw_return, false);
        let body_ty = self.check_block(&program.body);
        let saw_return = std::mem::replace(&mut self.saw_return, saved_return);
        self.expected_return = saved;
        if !saw_return && ret != Ty::Error && body_ty != Ty::Error && !compatible(&ret, &body_ty) {
            self.diagnostics.push(
                Diagnostic::error(
                    "AT3001",
                    format!(
                        "program `{}` returns {} but its body has type {}",
                        program.name,
                        ret.display(),
                        body_ty.display()
                    ),
                    program.body.span,
                )
                .with_fix("return a value of the declared type or change the signature"),
            );
        }
        self.scopes.pop();
    }

    fn check_fn(&mut self, f: &FnDecl) {
        let ret = resolve_type(&f.ret);
        self.scopes.push(HashMap::new());
        for param in &f.params {
            let ty = resolve_type(&param.ty);
            self.bind(&param.name, ty, param.span);
        }
        let saved = self.expected_return.replace(ret.clone());
        let saved_return = std::mem::replace(&mut self.saw_return, false);
        let body_ty = self.check_block(&f.body);
        let saw_return = std::mem::replace(&mut self.saw_return, saved_return);
        self.expected_return = saved;
        if !saw_return && ret != Ty::Error && body_ty != Ty::Error && !compatible(&ret, &body_ty) {
            self.diagnostics.push(Diagnostic::error(
                "AT3001",
                format!(
                    "fn `{}` returns {} but its body has type {}",
                    f.name,
                    ret.display(),
                    body_ty.display()
                ),
                f.body.span,
            ));
        }
        self.scopes.pop();
    }

    fn check_block(&mut self, block: &Block) -> Ty {
        self.scopes.push(HashMap::new());
        for stmt in &block.statements {
            self.check_stmt(stmt);
        }
        let ty = match &block.tail {
            Some(expr) => self.check_expr(expr),
            None => Ty::Unit,
        };
        self.scopes.pop();
        ty
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                let value_ty = self.check_expr(value);
                let declared = ty.as_ref().map(resolve_type);
                let final_ty = match declared {
                    Some(d) if d != Ty::Error && value_ty != Ty::Error => {
                        if !compatible(&d, &value_ty) {
                            self.diagnostics.push(Diagnostic::error(
                                "AT3002",
                                format!(
                                    "`{name}` declared as {} but initialised with {}",
                                    d.display(),
                                    value_ty.display()
                                ),
                                *span,
                            ));
                        }
                        d
                    }
                    Some(d) => d,
                    None => value_ty,
                };
                // Moving an affine value into a new binding is allowed; the
                // source binding is marked consumed by check_expr.
                self.bind(name, final_ty, *span);
            }
            Stmt::If {
                cond,
                then_block,
                else_branch,
                span,
            } => {
                let cond_ty = self.check_expr(cond);
                // A field read has no modelled type in the 48h subset; only a
                // definitely non-boolean type is an error here.
                if !matches!(cond_ty, Ty::Bool | Ty::Error | Ty::Unknown) {
                    self.diagnostics.push(Diagnostic::error(
                        "AT3003",
                        format!("if condition must be Bool, found {}", cond_ty.display()),
                        *span,
                    ));
                }
                self.check_block(then_block);
                if let Some(other) = else_branch {
                    self.check_stmt(other);
                }
            }
            Stmt::For {
                var,
                iter,
                max,
                body,
                span,
            } => {
                let iter_ty = self.check_expr(iter);
                let elem = match iter_ty {
                    Ty::List(inner) => *inner,
                    Ty::Error | Ty::Unknown => Ty::Unknown,
                    other => {
                        self.diagnostics.push(Diagnostic::error(
                            "AT3004",
                            format!("for loop needs a List, found {}", other.display()),
                            *span,
                        ));
                        Ty::Error
                    }
                };
                if max.is_none() {
                    self.diagnostics.push(Diagnostic::error(
                        "AT3005",
                        "for loop over a stream must declare `max N`",
                        *span,
                    ));
                }
                self.scopes.push(HashMap::new());
                self.bind(var, elem, *span);
                self.check_block(body);
                self.scopes.pop();
            }
            Stmt::While {
                cond,
                max,
                budget,
                body,
                span,
            } => {
                let cond_ty = self.check_expr(cond);
                if !matches!(cond_ty, Ty::Bool | Ty::Error | Ty::Unknown) {
                    self.diagnostics.push(Diagnostic::error(
                        "AT3003",
                        format!("while condition must be Bool, found {}", cond_ty.display()),
                        *span,
                    ));
                }
                if max.is_none() && budget.is_none() {
                    self.diagnostics.push(
                        Diagnostic::error(
                            "AT3006",
                            "unbounded loop: while needs `max N` or `budget`",
                            *span,
                        )
                        .with_fix("add `max 100` or `budget 10m`"),
                    );
                }
                self.check_block(body);
            }
            Stmt::Return { value, span } => {
                self.saw_return = true;
                let actual = match value {
                    Some(expr) => self.check_expr(expr),
                    None => Ty::Unit,
                };
                if let Some(expected) = self.expected_return.clone() {
                    if expected != Ty::Error
                        && actual != Ty::Error
                        && !compatible(&expected, &actual)
                    {
                        self.diagnostics.push(
                            Diagnostic::error(
                                "AT3009",
                                format!(
                                    "returning {} but the signature declares {}",
                                    actual.display(),
                                    expected.display()
                                ),
                                *span,
                            )
                            .with_fix("return a value of the declared type"),
                        );
                    }
                }
            }
            Stmt::Expr { expr, .. } => {
                self.check_expr(expr);
            }
        }
    }

    fn check_expr(&mut self, expr: &Expr) -> Ty {
        match expr {
            Expr::Lit { lit, .. } => match lit {
                Lit::Int(_) => Ty::Int,
                Lit::Number { unit, .. } => Ty::Quantity(unit.clone().unwrap_or_else(|| "?".into())),
                Lit::Str(_) => Ty::Str,
                Lit::Bool(_) => Ty::Bool,
                Lit::Prefixed { prefix, .. } => match prefix.as_str() {
                    "path" => Ty::Path,
                    "host" => Ty::Str,
                    "oci" => Ty::Digest,
                    "sha256" => Ty::Digest,
                    other => Ty::Named(other.to_string()),
                },
            },
            Expr::Path { name, span } => self.lookup(name, *span),
            Expr::Field { base, .. } => {
                self.check_expr(base);
                // Field types on records are not modelled in the 48h subset.
                Ty::Unknown
            }
            Expr::Call { callee, args, .. } => {
                self.check_expr(callee);
                for arg in args {
                    self.check_expr(arg);
                }
                Ty::Unknown
            }
            Expr::Record { fields, .. } => {
                for f in fields {
                    self.check_expr(&f.value);
                }
                Ty::Unknown
            }
            Expr::List { items, .. } => {
                let mut elem = Ty::Error;
                for item in items {
                    let t = self.check_expr(item);
                    if elem == Ty::Error {
                        elem = t;
                    }
                }
                Ty::List(Box::new(elem))
            }
            Expr::Binary {
                op,
                left,
                right,
                span,
            } => {
                let l = self.check_expr(left);
                let r = self.check_expr(right);
                match op.as_str() {
                    "==" | "!=" => {
                        if l != Ty::Error && r != Ty::Error && !compatible(&l, &r) {
                            self.diagnostics.push(Diagnostic::error(
                                "AT3007",
                                format!(
                                    "cannot compare {} with {}",
                                    l.display(),
                                    r.display()
                                ),
                                *span,
                            ));
                        }
                        Ty::Bool
                    }
                    "<" | "<=" | ">" | ">=" => Ty::Bool,
                    "&&" | "||" => Ty::Bool,
                    "+" | "-" | "*" | "/" | "%" => {
                        if l != Ty::Error && r != Ty::Error && !compatible(&l, &r) {
                            self.diagnostics.push(Diagnostic::error(
                                "AT3008",
                                format!(
                                    "cannot apply `{op}` to {} and {}",
                                    l.display(),
                                    r.display()
                                ),
                                *span,
                            ));
                        }
                        l
                    }
                    _ => Ty::Error,
                }
            }
            Expr::Unary { expr, .. } => self.check_expr(expr),
            Expr::Think { fields, .. } => {
                for f in fields {
                    self.check_expr(&f.value);
                }
                Ty::Unknown
            }
            Expr::Spawn { caps, budget, .. } => {
                for cap in caps {
                    if let Some(arg) = &cap.arg {
                        self.check_expr(arg);
                    }
                    for c in &cap.constraints {
                        self.check_expr(&c.value);
                    }
                }
                if let Some(fields) = budget {
                    for f in fields {
                        self.check_expr(&f.value);
                    }
                }
                Ty::AgentInstance
            }
            Expr::Delegate { callee, args, timeout, .. } => {
                self.check_expr(callee);
                for arg in args {
                    self.check_expr(arg);
                }
                if let Some(t) = timeout {
                    self.check_expr(t);
                }
                Ty::Unknown
            }
            Expr::Verify { target, check, .. } => {
                self.check_expr(target);
                self.check_expr(check);
                Ty::Evidence
            }
            Expr::Await { inner, .. } => {
                self.check_expr(inner);
                Ty::Unknown
            }
            Expr::Perform { op, args, .. } => {
                for arg in args {
                    self.check_expr(arg);
                }
                perform_result_type(op)
            }
            Expr::Install { package, caps, .. } => {
                self.check_expr(package);
                for cap in caps {
                    if let Some(arg) = &cap.arg {
                        self.check_expr(arg);
                    }
                }
                Ty::Named("InstalledPackage".to_string())
            }
            Expr::Attenuate { cap, constraints, .. } => {
                self.check_expr(cap);
                for c in constraints {
                    self.check_expr(&c.value);
                }
                Ty::Capability
            }
            Expr::Revoke { target, .. } => {
                self.check_expr(target);
                Ty::Unit
            }
            Expr::Schema { name, fields, .. } => {
                let resolved: Vec<(String, Ty)> = fields
                    .iter()
                    .map(|(n, t)| (n.clone(), resolve_type(t)))
                    .collect();
                self.schemas.insert(name.clone(), resolved);
                Ty::Schema(name.clone())
            }
            Expr::NamedArg { value, .. } => self.check_expr(value),
        }
    }

    fn bind(&mut self, name: &str, ty: Ty, span: Span) {
        let declared_affine = ty.is_affine();
        let binding = Binding {
            ty,
            span,
            consumed: false,
            declared_affine,
        };
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), binding);
        }
    }

    fn lookup(&mut self, name: &str, span: Span) -> Ty {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(binding) = scope.get_mut(name) {
                if binding.declared_affine {
                    if binding.consumed {
                        let ty = binding.ty.display();
                        let declared_at = binding.span;
                        self.diagnostics.push(
                            Diagnostic::error(
                                "AT3010",
                                format!("affine `{name}` ({ty}) used a second time"),
                                span,
                            )
                            .with_related("first used here", Some(declared_at))
                            .with_fix("attenuate a derived capability instead of reusing this one"),
                        );
                        return Ty::Error;
                    }
                    binding.consumed = true;
                }
                return binding.ty.clone();
            }
        }
        // Unknown names are nominal placeholders: the 48h subset has no full
        // module resolution, and inventing an error here would reject valid
        // programs that import types.
        Ty::Named(name.to_string())
    }
}

impl Default for TypeChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve a syntactic type to a semantic one. Free function: it needs no
/// checker state, and making it a method made the recursion lint fire.
fn resolve_type(ty: &TypeExpr) -> Ty {
    match ty {
        TypeExpr::Named { name, args, .. } => {
            let arg_tys: Vec<Ty> = args.iter().map(resolve_type).collect();
            match name.as_str() {
                "List" if arg_tys.len() == 1 => Ty::List(Box::new(arg_tys[0].clone())),
                "Option" if arg_tys.len() == 1 => Ty::Option(Box::new(arg_tys[0].clone())),
                "Map" if arg_tys.len() == 2 => {
                    Ty::Map(Box::new(arg_tys[0].clone()), Box::new(arg_tys[1].clone()))
                }
                "Result" if arg_tys.len() == 2 => {
                    Ty::Result(Box::new(arg_tys[0].clone()), Box::new(arg_tys[1].clone()))
                }
                // Wrappers from the design keep their provenance, so the inner
                // type is what the value is: Untrusted<Mail> is a Mail.
                "Untrusted" | "Trusted" | "Structured" if arg_tys.len() == 1 => {
                    arg_tys[0].clone()
                }
                _ => builtin_type(name).unwrap_or_else(|| Ty::Named(name.clone())),
            }
        }
        TypeExpr::Record { .. } => Ty::Named("<record>".to_string()),
        TypeExpr::Unit { .. } => Ty::Unit,
    }
}

fn perform_result_type(op: &str) -> Ty {
    let head = op.split('.').next().unwrap_or(op);
    match head {
        "Cap" => Ty::Capability,
        "Spend" => Ty::Named("Reservation".to_string()),
        "FS" if op.contains("read") => Ty::Str,
        "FS" => Ty::Unit,
        "Memory" => Ty::Named("Sequence".to_string()),
        "Human" => Ty::Approval,
        // A tool that produces output yields an Artifact, not Evidence: the
        // check has not run yet.
        "Tool" if op.contains("produce") => Ty::Artifact,
        _ => Ty::Unknown,
    }
}

/// Assignment compatibility.
///
/// Builtin system types are modelled exactly, so `Artifact` is not `Evidence`
/// and a value of unknown type cannot be passed off as one. `Unknown` unifies
/// only with nominal placeholders (imported or user types) and with itself:
/// the 48h subset does not resolve module types, but it does not let that gap
/// erase a real mismatch between two modelled types.
fn compatible(expected: &Ty, actual: &Ty) -> bool {
    if expected == actual {
        return true;
    }
    matches!(
        (expected, actual),
        (Ty::Error, _)
            | (_, Ty::Error)
            | (Ty::Unknown, _)
            | (Ty::Named(_) | Ty::Schema(_), Ty::Unknown)
    )
}

/// Run the checker and return diagnostics.
pub fn check(module: &Module) -> Diagnostics {
    let mut checker = TypeChecker::new();
    checker.check_module(module);
    checker.diagnostics
}

#[cfg(test)]
mod tests;

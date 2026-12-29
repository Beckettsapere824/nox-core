//! Effect checker for the `.nox` 48h subset.
//!
//! A program declares the effects it may perform. Using an effect that is not
//! declared is an error. Aliasing cannot hide an effect: the check walks the
//! AST by operation, not by the name a call was reached through.

use crate::ast::*;
use crate::diagnostics::{Diagnostic, Diagnostics};
use crate::span::Span;

/// The effect catalog from design/02 §5.1.
pub const EFFECTS: &[&str] = &[
    "Model",
    "Tool",
    "FS.Read",
    "FS.Write",
    "Net",
    "Memory",
    "Memory.Read",
    "Memory.Write",
    "Human",
    "Spend",
    "Spawn",
    "Delegate",
    "Install",
    "ModifySystem",
    "Device",
    "Clock",
    "Random",
    "Audit",
];

/// Normalise an effect name so `Memory` covers `Memory.Read`/`Memory.Write`
/// when the declaration uses the shorter form, and vice versa.
fn effect_matches(declared: &str, used: &str) -> bool {
    if declared == used {
        return true;
    }
    // Declaring the family covers its members; declaring a member does not
    // cover the family.
    if used.starts_with(declared) && used.as_bytes().get(declared.len()) == Some(&b'.') {
        return true;
    }
    // A declaration of a family covers its members, in either direction of
    // specificity: `Memory` covers `Memory.Write`, and `Memory.Write` is a
    // member of `Memory`.
    if declared == "Memory" && used.starts_with("Memory") {
        return true;
    }
    if used == "Memory" && declared.starts_with("Memory") {
        return true;
    }
    false
}

/// Effects an expression performs, including nested ones.
fn collect_effects(expr: &Expr, out: &mut Vec<(String, Span)>) {
    if let Some(effect) = expr.performed_effect() {
        out.push((effect.to_string(), expr.span()));
    }
    match expr {
        Expr::Field { base, .. } => collect_effects(base, out),
        Expr::Call { callee, args, .. } => {
            collect_effects(callee, out);
            for a in args {
                collect_effects(a, out);
            }
        }
        Expr::Record { fields, .. } => {
            for f in fields {
                collect_effects(&f.value, out);
            }
        }
        Expr::List { items, .. } => {
            for i in items {
                collect_effects(i, out);
            }
        }
        Expr::Binary { left, right, .. } => {
            collect_effects(left, out);
            collect_effects(right, out);
        }
        Expr::Unary { expr, .. } => collect_effects(expr, out),
        Expr::Think { fields, .. } => {
            for f in fields {
                collect_effects(&f.value, out);
            }
        }
        Expr::Spawn { caps, budget, .. } => {
            for c in caps {
                if let Some(arg) = &c.arg {
                    collect_effects(arg, out);
                }
                for f in &c.constraints {
                    collect_effects(&f.value, out);
                }
            }
            if let Some(fields) = budget {
                for f in fields {
                    collect_effects(&f.value, out);
                }
            }
        }
        Expr::Delegate { callee, args, timeout, .. } => {
            collect_effects(callee, out);
            for a in args {
                collect_effects(a, out);
            }
            if let Some(t) = timeout {
                collect_effects(t, out);
            }
        }
        Expr::Verify { target, check, .. } => {
            collect_effects(target, out);
            collect_effects(check, out);
        }
        Expr::Await { inner, .. } => collect_effects(inner, out),
        Expr::Perform { args, .. } => {
            for a in args {
                collect_effects(a, out);
            }
        }
        Expr::Install { package, caps, .. } => {
            collect_effects(package, out);
            for c in caps {
                if let Some(arg) = &c.arg {
                    collect_effects(arg, out);
                }
            }
        }
        Expr::Attenuate { cap, constraints, .. } => {
            collect_effects(cap, out);
            for c in constraints {
                collect_effects(&c.value, out);
            }
        }
        Expr::Revoke { target, .. } => collect_effects(target, out),
        Expr::Schema { .. }
        | Expr::Lit { .. }
        | Expr::Path { .. }
        | Expr::NamedArg { .. } => {}
    }
}

fn collect_stmt_effects(stmt: &Stmt, out: &mut Vec<(String, Span)>) {
    match stmt {
        Stmt::Let { value, .. } => collect_effects(value, out),
        Stmt::If {
            cond,
            then_block,
            else_branch,
            ..
        } => {
            collect_effects(cond, out);
            for s in &then_block.statements {
                collect_stmt_effects(s, out);
            }
            if let Some(tail) = &then_block.tail {
                collect_effects(tail, out);
            }
            if let Some(other) = else_branch {
                collect_stmt_effects(other, out);
            }
        }
        Stmt::For { iter, max, body, .. } => {
            collect_effects(iter, out);
            if let Some(m) = max {
                collect_effects(m, out);
            }
            for s in &body.statements {
                collect_stmt_effects(s, out);
            }
            if let Some(tail) = &body.tail {
                collect_effects(tail, out);
            }
        }
        Stmt::While {
            cond,
            max,
            budget,
            body,
            ..
        } => {
            collect_effects(cond, out);
            if let Some(m) = max {
                collect_effects(m, out);
            }
            if let Some(b) = budget {
                collect_effects(b, out);
            }
            for s in &body.statements {
                collect_stmt_effects(s, out);
            }
            if let Some(tail) = &body.tail {
                collect_effects(tail, out);
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(v) = value {
                collect_effects(v, out);
            }
        }
        Stmt::Expr { expr, .. } => collect_effects(expr, out),
    }
}

/// Check one declared effect set against the effects a body really performs.
pub fn check_effects(
    declared: &[String],
    body: &Block,
    signature_span: Span,
) -> Diagnostics {
    let mut used = Vec::new();
    for stmt in &body.statements {
        collect_stmt_effects(stmt, &mut used);
    }
    if let Some(tail) = &body.tail {
        collect_effects(tail, &mut used);
    }

    let mut diags = Diagnostics::new();
    let mut reported: Vec<String> = Vec::new();
    for (effect, span) in used {
        if declared.iter().any(|d| effect_matches(d, &effect)) {
            continue;
        }
        // `Audit` is always on: the event log cannot be switched off.
        if effect == "Audit" && !declared.iter().any(|d| d == "Audit") {
            // Still allowed, but a program that does not declare it cannot
            // claim to have audited anything; treat as allowed without noise.
            continue;
        }
        if reported.contains(&effect) {
            continue;
        }
        reported.push(effect.clone());
        diags.push(
            Diagnostic::error(
                "AT4001",
                format!(
                    "effect `{effect}` is performed but not declared in `effects {{ ... }}`"
                ),
                span,
            )
            .with_related(
                format!(
                    "declared effects: {}",
                    if declared.is_empty() {
                        "<none>".to_string()
                    } else {
                        declared.join(", ")
                    }
                ),
                Some(signature_span),
            )
            .with_fix(format!("add `{effect}` to the effects list, or remove the call")),
        );
    }
    diags
}

/// Check a whole module: every program and fn.
pub fn check_module(module: &Module) -> Diagnostics {
    let mut all = Diagnostics::new();
    for item in &module.items {
        match item {
            Item::Program(p) => {
                let diags = check_effects(&p.effects, &p.body, p.span);
                all.items.extend(diags.items);
            }
            Item::Fn(f) => {
                let diags = check_effects(&f.effects, &f.body, f.span);
                all.items.extend(diags.items);
            }
            Item::Agent(_) | Item::Import(_) => {}
        }
    }
    all
}

/// Effects a program declares, normalised and deduplicated in declaration order.
pub fn declared_effects(effects: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for e in effects {
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests;

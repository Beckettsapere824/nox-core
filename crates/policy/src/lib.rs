//! Compile `.nox` IR capability requirements into Cedar policy queries.
//!
//! Two things are load-bearing:
//! 1. Default deny. An empty policy set allows nothing; a policy set only
//!    permits what the IR explicitly asked for.
//! 2. Forbid wins. A `forbid` in the loaded policy set overrides any `permit`
//!    this compiler emits, and the compiler never emits a `forbid`.
//!
//! The engine is the real `cedar-policy` crate, not a reimplementation.

use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request,
};
use nox_lang::ir::{Ir, IrCapability, IrExpr, IrStmt};
use serde::{Deserialize, Serialize};

/// One authorization query the IR expects the runtime to be able to answer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryTemplate {
    pub principal: String,
    pub action: String,
    pub resource: String,
    /// Cedar source lines that permit exactly this query.
    pub permit: String,
    /// What the IR required, for audit.
    pub required_by: String,
}

/// The compiled policy bundle for one program.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub program: String,
    pub queries: Vec<QueryTemplate>,
    /// Complete Cedar source: the emitted permits only.
    pub cedar: String,
    /// Entity types the query set assumes.
    pub entity_types: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyError {
    Cedar(String),
}

/// Compile the capability requirements of an IR program into query templates.
pub fn compile(ir: &Ir, program_index: usize) -> Result<PolicyBundle, PolicyError> {
    let program = ir
        .programs
        .get(program_index)
        .ok_or_else(|| PolicyError::Cedar(format!("no program at index {program_index}")))?;

    let mut caps: Vec<IrCapability> = program.capabilities.clone();
    collect_inline_caps(&program.body, &mut caps);

    let mut queries = Vec::new();
    let mut permits = Vec::new();
    for cap in &caps {
        let action = action_for_resource(&cap.resource);
        let resource = resource_for_cap(cap);
        let permit = format!(
            "permit(principal, action == Action::\"{action}\", resource == {resource});"
        );
        permits.push(permit.clone());
        queries.push(QueryTemplate {
            principal: "Nox::Principal".to_string(),
            action: format!("Action::\"{action}\""),
            resource: resource.clone(),
            permit,
            required_by: format!("{} {:?}", cap.resource, cap.constraints),
        });
    }

    let mut entity_types = vec!["Nox::Principal".to_string()];
    entity_types.push("Nox::Resource".to_string());

    Ok(PolicyBundle {
        program: program.name.clone(),
        queries,
        cedar: permits.join("\n"),
        entity_types,
    })
}

fn collect_inline_caps(block: &nox_lang::ir::IrBlock, out: &mut Vec<IrCapability>) {
    for stmt in &block.statements {
        match stmt {
            IrStmt::Let { value, .. } | IrStmt::Expr { expr: value } => {
                collect_expr_caps(value, out)
            }
            IrStmt::If {
                cond,
                then_block,
                else_block,
            } => {
                collect_expr_caps(cond, out);
                collect_inline_caps(then_block, out);
                if let Some(e) = else_block {
                    collect_inline_caps(e, out);
                }
            }
            IrStmt::For { iter, body, .. } => {
                collect_expr_caps(iter, out);
                collect_inline_caps(body, out);
            }
            IrStmt::While { cond, body, .. } => {
                collect_expr_caps(cond, out);
                collect_inline_caps(body, out);
            }
            IrStmt::Return { value } => {
                if let Some(v) = value {
                    collect_expr_caps(v, out);
                }
            }
        }
    }
}

fn collect_expr_caps(expr: &IrExpr, out: &mut Vec<IrCapability>) {
    match expr {
        IrExpr::Spawn { capabilities, .. } | IrExpr::Install { capabilities, .. } => {
            out.extend(capabilities.iter().cloned());
        }
        IrExpr::Call { callee, args } => {
            collect_expr_caps(callee, out);
            for a in args {
                collect_expr_caps(a, out);
            }
        }
        IrExpr::Delegate { callee, args, .. } => {
            collect_expr_caps(callee, out);
            for a in args {
                collect_expr_caps(a, out);
            }
        }
        IrExpr::List { items } => {
            for i in items {
                collect_expr_caps(i, out);
            }
        }
        IrExpr::Record { fields } => {
            for (_, v) in fields {
                collect_expr_caps(v, out);
            }
        }
        _ => {}
    }
}

/// Map a capability resource to the Cedar action name.
pub fn action_for_resource(resource: &str) -> String {
    match resource {
        "fs.read" => "fs_read".to_string(),
        "fs.write" => "fs_write".to_string(),
        "net.connect" => "net_connect".to_string(),
        "tool.run" => "tool_run".to_string(),
        "model.call" => "model_call".to_string(),
        other => other.replace('.', "_"),
    }
}

fn resource_for_cap(cap: &IrCapability) -> String {
    // The resource value is the first constraint value, quoted. A capability
    // with no constraint is scoped to its action alone.
    match cap.constraints.first() {
        Some(c) => format!("Nox::Resource::\"{}:{}\"", c.dimension, escape(&c.value)),
        None => "Nox::Resource::\"*\"".to_string(),
    }
}

fn escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Evaluate one query against a policy set, using the real Cedar engine.
pub fn decide(policy_src: &str, principal: &str, action: &str, resource: &str) -> Result<bool, PolicyError> {
    let policies =
        PolicySet::from_str(policy_src).map_err(|e| PolicyError::Cedar(e.to_string()))?;
    let p = EntityUid::from_str(principal).map_err(|e| PolicyError::Cedar(e.to_string()))?;
    let a = EntityUid::from_str(action).map_err(|e| PolicyError::Cedar(e.to_string()))?;
    let r = EntityUid::from_str(resource).map_err(|e| PolicyError::Cedar(e.to_string()))?;
    let request = Request::new(p, a, r, Context::empty(), None)
        .map_err(|e| PolicyError::Cedar(e.to_string()))?;
    let entities = Entities::empty();
    Ok(Authorizer::new()
        .is_authorized(&request, &policies, &entities)
        .decision()
        == Decision::Allow)
}

/// Verify the bundle's permits actually allow exactly the queries it lists,
/// and that an unrelated query stays denied.
pub fn verify_bundle(bundle: &PolicyBundle) -> Result<(), PolicyError> {
    let principal = r#"Nox::Principal::"thinking""#;
    for query in &bundle.queries {
        let allowed = decide(&bundle.cedar, principal, &query.action, &query.resource)?;
        if !allowed {
            return Err(PolicyError::Cedar(format!(
                "bundle does not permit its own query {} {} {}",
                query.action, query.resource, query.permit
            )));
        }
    }
    // An action nobody asked for must be denied by default.
    let unrelated = decide(
        &bundle.cedar,
        principal,
        r#"Action::"root_shell""#,
        r#"Nox::Resource::"*""#,
    )?;
    if unrelated {
        return Err(PolicyError::Cedar(
            "default deny failed: unrelated action was permitted".to_string(),
        ));
    }
    Ok(())
}

/// A `forbid` in the supplied policy set must override the bundle's permits.
pub fn forbid_overrides(bundle: &PolicyBundle, forbid: &str) -> Result<bool, PolicyError> {
    let combined = format!("{}\n{}", bundle.cedar, forbid);
    let principal = r#"Nox::Principal::"thinking""#;
    match bundle.queries.first() {
        Some(q) => {
            let allowed = decide(&combined, principal, &q.action, &q.resource)?;
            Ok(!allowed)
        }
        None => Ok(true),
    }
}

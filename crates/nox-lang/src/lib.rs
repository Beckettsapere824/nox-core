//! Nox language crate: lexer, parser and AST for the `.nox` 48h subset.
//! Type, effect, taint, IR and enforcement compilation land in T34–T40.

pub mod ast;
pub mod capability;
pub mod diagnostics;
pub mod effects;
pub mod ir;
pub mod lexer;
pub mod parser;
pub mod span;
pub mod taint;
pub mod typeck;

pub use ast::Module;
pub use capability::{includes, Capability, Constraint, InclusionError};
pub use diagnostics::{code_meaning, Diagnostic, Diagnostics, Severity};
pub use effects::{check_effects, declared_effects, EFFECTS};
pub use ir::{compile as compile_ir, Ir, IR_SCHEMA_VERSION};
pub use lexer::{lex, LexError, Token, TokenKind};
pub use parser::{parse, ParseError};
pub use span::Span;
pub use taint::{check_sink, Origin, Provenance, Sink, SinkDecision, SinkUse};
pub use typeck::{check as typecheck, Ty, TypeChecker};

pub const LANGUAGE_NAME: &str = "Nox";
pub const FILE_SUFFIX: &str = ".nox";
pub const LANGUAGE_VERSION: &str = "0.1";

pub fn language_id() -> &'static str {
    LANGUAGE_NAME
}

#[cfg(test)]
mod tests;

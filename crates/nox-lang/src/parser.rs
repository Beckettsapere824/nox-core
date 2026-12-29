//! Recursive-descent parser for the `.nox` 48h subset.
//!
//! Every error carries a code, a message and a span. The parser never panics
//! on malformed input; a missing closing brace produces a diagnostic, not a
//! crash.

use crate::ast::*;
use crate::lexer::{lex, Token, TokenKind};
use crate::span::Span;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParseError {
    pub code: &'static str,
    pub message: String,
    pub span: Span,
}

pub fn parse(source: &str) -> Result<Module, ParseError> {
    let tokens = lex(source).map_err(|e| ParseError {
        code: e.code,
        message: e.message,
        span: e.span,
    })?;
    let mut p = Parser {
        tokens,
        pos: 0,
        source,
        consumed_semicolon: false,
    };
    p.module()
}

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    #[allow(dead_code)]
    source: &'a str,
    /// Set by `statement()` when it consumed a trailing `;`, used to tell a
    /// block tail expression from an expression statement.
    consumed_semicolon: bool,
}

type PResult<T> = Result<T, ParseError>;

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn advance(&mut self) -> Token {
        let t = self.tokens[self.pos.min(self.tokens.len() - 1)].clone();
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek_kind(), TokenKind::Eof)
    }

    fn err<T>(&self, code: &'static str, message: impl Into<String>) -> PResult<T> {
        Err(ParseError {
            code,
            message: message.into(),
            span: self.peek().span,
        })
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Keyword(k) if k == kw)
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Punct(q) if *q == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) -> PResult<Token> {
        if self.is_punct(p) {
            Ok(self.advance())
        } else {
            let found = describe(self.peek_kind());
            self.err(
                "AT1010",
                format!("expected `{p}`, found {found}"),
            )
        }
    }

    fn expect_kw(&mut self, kw: &str) -> PResult<Token> {
        if self.is_kw(kw) {
            Ok(self.advance())
        } else {
            let found = describe(self.peek_kind());
            self.err("AT1011", format!("expected `{kw}`, found {found}"))
        }
    }

    fn expect_ident(&mut self) -> PResult<(String, Span)> {
        match self.peek_kind().clone() {
            TokenKind::Ident(name) => {
                let span = self.advance().span;
                Ok((name, span))
            }
            other => {
                let found = describe(&other);
                self.err("AT1012", format!("expected identifier, found {found}"))
            }
        }
    }

    /// Accept an identifier or a keyword used as a name (`host`, `model`, ...).
    fn expect_name(&mut self) -> PResult<(String, Span)> {
        match self.peek_kind().clone() {
            TokenKind::Ident(name) => {
                let span = self.advance().span;
                Ok((name, span))
            }
            TokenKind::Keyword(name) => {
                let span = self.advance().span;
                Ok((name, span))
            }
            other => {
                let found = describe(&other);
                self.err("AT1012", format!("expected name, found {found}"))
            }
        }
    }

    fn module(&mut self) -> PResult<Module> {
        // `language nox 0.1;` (the design text says `at`; both are accepted).
        let version = if self.is_kw("language") {
            self.advance();
            if self.is_kw("nox") || self.is_kw("at") {
                self.advance();
            } else {
                return self.err("AT1013", "expected `nox` after `language`");
            }
            let version = match self.peek_kind().clone() {
                TokenKind::Number { value, unit } => {
                    self.advance();
                    match unit {
                        Some(u) => format!("{value}.{u}"),
                        None => value,
                    }
                }
                TokenKind::Int(n) => {
                    self.advance();
                    n.to_string()
                }
                other => {
                    let found = describe(&other);
                    return self.err("AT1014", format!("expected language version, found {found}"));
                }
            };
            self.expect_punct(";")?;
            version
        } else {
            return self.err("AT1015", "missing `language nox <version>;` header");
        };

        let mut items = Vec::new();
        while !self.at_eof() {
            items.push(self.item()?);
        }
        Ok(Module { version, items })
    }

    fn item(&mut self) -> PResult<Item> {
        if self.is_kw("import") {
            return self.import().map(Item::Import);
        }
        if self.is_kw("agent") {
            return self.agent().map(Item::Agent);
        }
        if self.is_kw("program") {
            return self.program().map(Item::Program);
        }
        if self.is_kw("async") {
            self.advance();
        }
        if self.is_kw("fn") {
            return self.function().map(Item::Fn);
        }
        let found = describe(self.peek_kind());
        self.err(
            "AT1016",
            format!("expected `import`, `agent`, `program` or `fn`, found {found}"),
        )
    }

    fn import(&mut self) -> PResult<ImportDecl> {
        let start = self.expect_kw("import")?.span;
        let mut path = match self.peek_kind().clone() {
            TokenKind::Ident(s) => {
                self.advance();
                s
            }
            TokenKind::Keyword(s) => {
                self.advance();
                s
            }
            other => {
                let found = describe(&other);
                return self.err("AT1017", format!("expected import path, found {found}"));
            }
        };
        while self.eat_punct(".") || self.eat_punct("::") {
            let (part, _) = self.expect_name()?;
            path.push('.');
            path.push_str(&part);
        }
        let alias = if self.is_kw("as") {
            self.advance();
            let (name, _) = self.expect_name()?;
            Some(name)
        } else {
            None
        };
        let end = self.expect_punct(";")?.span;
        Ok(ImportDecl {
            path,
            alias,
            span: start.merge(end),
        })
    }

    fn agent(&mut self) -> PResult<AgentDecl> {
        let start = self.expect_kw("agent")?.span;
        let (name, _) = self.expect_ident()?;
        self.expect_punct("{")?;
        let mut model = None;
        let mut memory = None;
        let mut budget = None;
        let mut restart = None;
        let mut isolation = None;
        while !self.is_punct("}") {
            let (field, _) = self.expect_name()?;
            self.expect_punct(":")?;
            match field.as_str() {
                "model" => model = Some(self.expr()?),
                "memory" => memory = Some(self.expr()?),
                "budget" => budget = Some(self.brace_fields()?),
                "restart" => restart = Some(self.expr()?),
                "isolation" => isolation = Some(self.expr()?),
                other => {
                    return self.err(
                        "AT1018",
                        format!("unknown agent field `{other}`"),
                    )
                }
            }
            self.eat_punct(";");
            self.eat_punct(",");
        }
        let end = self.expect_punct("}")?.span;
        Ok(AgentDecl {
            name,
            model,
            memory,
            budget,
            restart,
            isolation,
            span: start.merge(end),
        })
    }

    fn program(&mut self) -> PResult<ProgramDecl> {
        let start = self.expect_kw("program")?.span;
        let (name, _) = self.expect_ident()?;
        let params = self.params()?;
        self.expect_punct("->")?;
        let ret = self.type_expr()?;

        let mut effects = Vec::new();
        let mut requires = None;
        let mut ensures = None;
        // modifiers may appear in any order, each at most once
        loop {
            if self.is_kw("effects") {
                self.advance();
                effects = self.effect_list()?;
            } else if self.is_kw("requires") {
                self.advance();
                requires = Some(self.expr()?);
            } else if self.is_kw("ensures") {
                self.advance();
                ensures = Some(self.expr()?);
            } else {
                break;
            }
        }

        let body = self.block()?;
        let span = start.merge(body.span);
        Ok(ProgramDecl {
            name,
            params,
            ret,
            effects,
            requires,
            ensures,
            body,
            span,
        })
    }

    fn function(&mut self) -> PResult<FnDecl> {
        let start = self.expect_kw("fn")?.span;
        let (name, _) = self.expect_ident()?;
        let params = self.params()?;
        self.expect_punct("->")?;
        let ret = self.type_expr()?;
        let mut effects = Vec::new();
        if self.is_kw("effects") {
            self.advance();
            effects = self.effect_list()?;
        }
        let body = self.block()?;
        let span = start.merge(body.span);
        Ok(FnDecl {
            name,
            params,
            ret,
            effects,
            body,
            span,
        })
    }

    fn params(&mut self) -> PResult<Vec<Param>> {
        self.expect_punct("(")?;
        let mut params = Vec::new();
        while !self.is_punct(")") {
            let (name, name_span) = self.expect_ident()?;
            self.expect_punct(":")?;
            let ty = self.type_expr()?;
            let span = name_span.merge(ty.span());
            params.push(Param { name, ty, span });
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(params)
    }

    fn effect_list(&mut self) -> PResult<Vec<String>> {
        self.expect_punct("{")?;
        let mut effects = Vec::new();
        while !self.is_punct("}") {
            let (name, _) = self.expect_name()?;
            let mut full = name;
            // FS.Read / FS.Write / Memory.Read are dotted
            while self.eat_punct(".") {
                let (part, _) = self.expect_name()?;
                full.push('.');
                full.push_str(&part);
            }
            effects.push(full);
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct("}")?;
        Ok(effects)
    }

    fn type_expr(&mut self) -> PResult<TypeExpr> {
        if self.is_punct("{") {
            let start = self.advance().span;
            let mut fields = Vec::new();
            while !self.is_punct("}") {
                let (name, _) = self.expect_name()?;
                self.expect_punct(":")?;
                let ty = self.type_expr()?;
                fields.push((name, ty));
                if !self.eat_punct(",") {
                    break;
                }
            }
            let end = self.expect_punct("}")?.span;
            return Ok(TypeExpr::Record {
                fields,
                span: start.merge(end),
            });
        }
        let (name, start) = self.expect_name()?;
        let mut args = Vec::new();
        let mut span = start;
        if self.eat_punct("<") {
            while !self.is_punct(">") {
                let arg = self.type_expr()?;
                span = span.merge(arg.span());
                args.push(arg);
                if !self.eat_punct(",") {
                    break;
                }
            }
            let end = self.expect_punct(">")?.span;
            span = span.merge(end);
        }
        Ok(TypeExpr::Named { name, args, span })
    }

    fn block(&mut self) -> PResult<Block> {
        let start = self.expect_punct("{")?.span;
        let mut statements = Vec::new();
        let mut tail: Option<Box<Expr>> = None;
        while !self.is_punct("}") {
            if self.at_eof() {
                return Err(ParseError {
                    code: "AT1020",
                    message: "unexpected end of file: missing `}`".to_string(),
                    span: start,
                });
            }
            let stmt = self.statement()?;
            let is_tail_candidate = match &stmt {
                Stmt::Expr { expr, span } => {
                    // A trailing expression with no semicolon is the block value.
                    !self.consumed_semicolon && expr.span().end == span.end
                }
                _ => false,
            };
            if is_tail_candidate {
                if let Stmt::Expr { expr, .. } = stmt {
                    tail = Some(Box::new(expr));
                }
                break;
            }
            statements.push(stmt);
        }
        let end = self.expect_punct("}")?.span;
        Ok(Block {
            statements,
            tail,
            span: start.merge(end),
        })
    }

    fn statement(&mut self) -> PResult<Stmt> {
        self.consumed_semicolon = false;
        if self.is_kw("let") {
            let start = self.advance().span;
            if self.is_kw("mut") {
                self.advance();
            }
            let (name, _) = self.expect_ident()?;
            let ty = if self.eat_punct(":") {
                Some(self.type_expr()?)
            } else {
                None
            };
            self.expect_punct("=")?;
            let value = self.expr()?;
            let end = self.expect_punct(";")?.span;
            return Ok(Stmt::Let {
                name,
                ty,
                value,
                span: start.merge(end),
            });
        }
        if self.is_kw("if") {
            let start = self.advance().span;
            let cond = self.expr()?;
            let then_block = self.block()?;
            let else_branch = if self.is_kw("else") {
                self.advance();
                if self.is_kw("if") {
                    Some(Box::new(self.statement()?))
                } else {
                    let block = self.block()?;
                    Some(Box::new(Stmt::Expr {
                        span: block.span,
                        expr: Expr::Record {
                            fields: Vec::new(),
                            span: block.span,
                        },
                    }))
                }
            } else {
                None
            };
            let span = start.merge(then_block.span);
            return Ok(Stmt::If {
                cond,
                then_block,
                else_branch,
                span,
            });
        }
        if self.is_kw("for") {
            let start = self.advance().span;
            let (var, _) = self.expect_ident()?;
            self.expect_kw("in")?;
            let iter = self.expr()?;
            let max = if self.is_kw("max") {
                self.advance();
                Some(self.expr()?)
            } else {
                None
            };
            let body = self.block()?;
            let span = start.merge(body.span);
            return Ok(Stmt::For {
                var,
                iter,
                max,
                body,
                span,
            });
        }
        if self.is_kw("while") {
            let start = self.advance().span;
            let cond = self.expr()?;
            let max = if self.is_kw("max") {
                self.advance();
                Some(self.expr()?)
            } else {
                None
            };
            let budget = if self.is_kw("budget") {
                self.advance();
                Some(self.expr()?)
            } else {
                None
            };
            let body = self.block()?;
            let span = start.merge(body.span);
            return Ok(Stmt::While {
                cond,
                max,
                budget,
                body,
                span,
            });
        }
        if self.is_kw("return") {
            let start = self.advance().span;
            let value = if self.is_punct(";") {
                None
            } else {
                Some(self.expr()?)
            };
            let end = self.expect_punct(";")?.span;
            return Ok(Stmt::Return {
                value,
                span: start.merge(end),
            });
        }

        let expr = self.expr()?;
        let span = expr.span();
        if self.eat_punct(";") {
            self.consumed_semicolon = true;
        }
        Ok(Stmt::Expr { expr, span })
    }

    fn expr(&mut self) -> PResult<Expr> {
        self.binary(0)
    }

    fn binary(&mut self, min_prec: u8) -> PResult<Expr> {
        let mut left = self.unary()?;
        while let Some((op, prec)) = self.binary_op() {
            if prec < min_prec {
                break;
            }
            self.advance();
            let right = self.binary(prec + 1)?;
            let span = left.span().merge(right.span());
            left = Expr::Binary {
                op: op.to_string(),
                left: Box::new(left),
                right: Box::new(right),
                span,
            };
        }
        Ok(left)
    }

    fn binary_op(&self) -> Option<(&'static str, u8)> {
        match self.peek_kind() {
            TokenKind::Punct(p) => match *p {
                "||" => Some(("||", 1)),
                "&&" => Some(("&&", 2)),
                "==" => Some(("==", 3)),
                "!=" => Some(("!=", 3)),
                "<" => Some(("<", 4)),
                "<=" => Some(("<=", 4)),
                ">" => Some((">", 4)),
                ">=" => Some((">=", 4)),
                "+" => Some(("+", 5)),
                "-" => Some(("-", 5)),
                "*" => Some(("*", 6)),
                "/" => Some(("/", 6)),
                "%" => Some(("%", 6)),
                _ => None,
            },
            _ => None,
        }
    }

    fn unary(&mut self) -> PResult<Expr> {
        if self.is_punct("!") || self.is_punct("-") {
            let op = match self.advance().kind {
                TokenKind::Punct(p) => p.to_string(),
                _ => unreachable!(),
            };
            let expr = self.unary()?;
            let span = expr.span();
            return Ok(Expr::Unary {
                op,
                expr: Box::new(expr),
                span,
            });
        }
        self.postfix()
    }

    fn postfix(&mut self) -> PResult<Expr> {
        let mut expr = self.primary()?;
        loop {
            if self.is_punct(".") {
                self.advance();
                let (name, name_span) = self.expect_name()?;
                let span = expr.span().merge(name_span);
                if self.is_punct("(") {
                    let args = self.call_args()?;
                    let callee = Expr::Field {
                        base: Box::new(expr),
                        name,
                        span,
                    };
                    expr = Expr::Call {
                        callee: Box::new(callee),
                        args,
                        span,
                    };
                } else {
                    expr = Expr::Field {
                        base: Box::new(expr),
                        name,
                        span,
                    };
                }
            } else if self.is_punct("(") {
                let args = self.call_args()?;
                let span = expr.span();
                expr = Expr::Call {
                    callee: Box::new(expr),
                    args,
                    span,
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn call_args(&mut self) -> PResult<Vec<Expr>> {
        self.expect_punct("(")?;
        let mut args = Vec::new();
        while !self.is_punct(")") {
            // `name: value` is a named argument, not a path expression.
            let named = matches!(
                self.peek_kind(),
                TokenKind::Ident(_) | TokenKind::Keyword(_)
            ) && self
                .tokens
                .get(self.pos + 1)
                .map(|t| matches!(t.kind, TokenKind::Punct(":")))
                .unwrap_or(false);
            if named {
                let (name, name_span) = self.expect_name()?;
                self.expect_punct(":")?;
                let value = self.expr()?;
                let span = name_span.merge(value.span());
                args.push(Expr::NamedArg {
                    name,
                    value: Box::new(value),
                    span,
                });
            } else {
                args.push(self.expr()?);
            }
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct(")")?;
        Ok(args)
    }

    fn primary(&mut self) -> PResult<Expr> {
        let token = self.peek().clone();
        match token.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr::Lit {
                    lit: Lit::Int(n),
                    span: token.span,
                })
            }
            TokenKind::Number { value, unit } => {
                self.advance();
                Ok(Expr::Lit {
                    lit: Lit::Number { value, unit },
                    span: token.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr::Lit {
                    lit: Lit::Str(s),
                    span: token.span,
                })
            }
            TokenKind::Prefixed { prefix, body } => {
                self.advance();
                Ok(Expr::Lit {
                    lit: Lit::Prefixed { prefix, body },
                    span: token.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                Ok(Expr::Path {
                    name,
                    span: token.span,
                })
            }
            TokenKind::Keyword(kw) => {
                // A keyword immediately followed by `(` is used as a callable
                // name: `check("cargo test")`, `model.call(...)`.
                let next_is_call = self
                    .tokens
                    .get(self.pos + 1)
                    .map(|t| matches!(t.kind, TokenKind::Punct("(") | TokenKind::Punct(".")))
                    .unwrap_or(false);
                if next_is_call && !matches!(kw.as_str(), "if" | "for" | "while" | "match") {
                    self.advance();
                    return Ok(Expr::Path {
                        name: kw,
                        span: token.span,
                    });
                }
                self.keyword_expr(&kw, token.span)
            }
            TokenKind::Punct("(") => {
                self.advance();
                let inner = self.expr()?;
                self.expect_punct(")")?;
                Ok(inner)
            }
            TokenKind::Punct("[") => {
                let start = self.advance().span;
                let mut items = Vec::new();
                while !self.is_punct("]") {
                    items.push(self.expr()?);
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                let end = self.expect_punct("]")?.span;
                Ok(Expr::List {
                    items,
                    span: start.merge(end),
                })
            }
            TokenKind::Punct("{") => {
                let start = token.span;
                let fields = self.brace_fields()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Record {
                    fields,
                    span: start.merge(end),
                })
            }
            other => {
                let found = describe(&other);
                self.err("AT1030", format!("expected expression, found {found}"))
            }
        }
    }

    fn keyword_expr(&mut self, kw: &str, span: Span) -> PResult<Expr> {
        match kw {
            "true" | "false" => {
                self.advance();
                Ok(Expr::Lit {
                    lit: Lit::Bool(kw == "true"),
                    span,
                })
            }
            "think" => {
                self.advance();
                let fields = self.brace_fields()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Think {
                    fields,
                    span: span.merge(end),
                })
            }
            "spawn" => {
                self.advance();
                let (agent, _) = self.expect_name()?;
                let mut caps = Vec::new();
                let mut budget = None;
                if self.is_kw("with") {
                    self.advance();
                    if self.is_kw("caps") {
                        self.advance();
                    }
                    caps = self.cap_list()?;
                }
                if self.is_kw("budget") {
                    self.advance();
                    budget = Some(self.brace_fields()?);
                }
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Spawn {
                    agent,
                    caps,
                    budget,
                    span: span.merge(end),
                })
            }
            "delegate" => {
                self.advance();
                let callee = self.postfix()?;
                let (callee, args) = match callee {
                    Expr::Call { callee, args, .. } => (callee, args),
                    other => {
                        let s = other.span();
                        return Err(ParseError {
                            code: "AT1031",
                            message: "delegate requires a method call, e.g. worker.run(plan)"
                                .to_string(),
                            span: s,
                        });
                    }
                };
                let timeout = if self.is_kw("timeout") {
                    self.advance();
                    Some(Box::new(self.expr()?))
                } else {
                    None
                };
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Delegate {
                    callee,
                    args,
                    timeout,
                    span: span.merge(end),
                })
            }
            "verify" => {
                self.advance();
                let target = self.unary()?;
                self.expect_kw("with")?;
                let check = self.unary()?;
                let end = check.span();
                Ok(Expr::Verify {
                    target: Box::new(target),
                    check: Box::new(check),
                    span: span.merge(end),
                })
            }
            "await" => {
                self.advance();
                let inner = self.unary()?;
                let end = inner.span();
                Ok(Expr::Await {
                    inner: Box::new(inner),
                    span: span.merge(end),
                })
            }
            "perform" => {
                self.advance();
                let (mut op, _) = self.expect_name()?;
                while self.eat_punct(".") {
                    let (part, _) = self.expect_name()?;
                    op.push('.');
                    op.push_str(&part);
                }
                let args = self.call_args()?;
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Perform {
                    op,
                    args,
                    span: span.merge(end),
                })
            }
            "install" => {
                self.advance();
                let package = self.unary()?;
                let mut caps = Vec::new();
                if self.is_kw("with") {
                    self.advance();
                    if self.is_kw("caps") {
                        self.advance();
                    }
                    caps = self.cap_list()?;
                }
                let end = self.tokens[self.pos.saturating_sub(1)].span;
                Ok(Expr::Install {
                    package: Box::new(package),
                    caps,
                    span: span.merge(end),
                })
            }
            "attenuate" => {
                self.advance();
                self.expect_punct("(")?;
                let cap = self.expr()?;
                self.expect_punct(",")?;
                let constraints = self.brace_fields()?;
                let end = self.expect_punct(")")?.span;
                Ok(Expr::Attenuate {
                    cap: Box::new(cap),
                    constraints,
                    span: span.merge(end),
                })
            }
            "revoke" => {
                self.advance();
                self.expect_punct("(")?;
                let target = self.expr()?;
                let end = self.expect_punct(")")?.span;
                Ok(Expr::Revoke {
                    target: Box::new(target),
                    span: span.merge(end),
                })
            }
            "schema" => {
                self.advance();
                let (name, _) = self.expect_ident()?;
                self.expect_punct("{")?;
                let mut fields = Vec::new();
                while !self.is_punct("}") {
                    let (fname, _) = self.expect_name()?;
                    self.expect_punct(":")?;
                    let ty = self.type_expr()?;
                    fields.push((fname, ty));
                    if !self.eat_punct(",") {
                        break;
                    }
                }
                let end = self.expect_punct("}")?.span;
                Ok(Expr::Schema {
                    name,
                    fields,
                    span: span.merge(end),
                })
            }
            other => self.err(
                "AT1032",
                format!("unexpected keyword `{other}` in expression position"),
            ),
        }
    }

    /// `{ name: expr, ... }`
    fn brace_fields(&mut self) -> PResult<Vec<Field>> {
        self.expect_punct("{")?;
        let mut fields = Vec::new();
        while !self.is_punct("}") {
            let (name, name_span) = self.expect_name()?;
            self.expect_punct(":")?;
            let value = self.expr()?;
            let span = name_span.merge(value.span());
            fields.push(Field { name, value, span });
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct("}")?;
        Ok(fields)
    }

    /// `{ fs.read(path"..."), net.deny }`
    fn cap_list(&mut self) -> PResult<Vec<CapReq>> {
        self.expect_punct("{")?;
        let mut caps = Vec::new();
        while !self.is_punct("}") {
            let start = self.peek().span;
            let (mut resource, _) = self.expect_name()?;
            while self.eat_punct(".") {
                let (part, _) = self.expect_name()?;
                resource.push('.');
                resource.push_str(&part);
            }
            let mut arg = None;
            let mut constraints = Vec::new();
            if self.is_punct("(") {
                self.advance();
                if !self.is_punct(")") {
                    // A bare `tier: mid` inside parens is a constraint list;
                    // otherwise it is a single positional argument.
                    if matches!(self.peek_kind(), TokenKind::Ident(_))
                        && self.tokens.get(self.pos + 1).map(|t| matches!(t.kind, TokenKind::Punct(":"))).unwrap_or(false)
                    {
                        while !self.is_punct(")") {
                            let (name, name_span) = self.expect_name()?;
                            self.expect_punct(":")?;
                            let value = self.expr()?;
                            let span = name_span.merge(value.span());
                            constraints.push(Field { name, value, span });
                            if !self.eat_punct(",") {
                                break;
                            }
                        }
                    } else {
                        arg = Some(self.expr()?);
                        if self.eat_punct(",") {
                            while !self.is_punct(")") {
                                let (name, name_span) = self.expect_name()?;
                                self.expect_punct(":")?;
                                let value = self.expr()?;
                                let span = name_span.merge(value.span());
                                constraints.push(Field { name, value, span });
                                if !self.eat_punct(",") {
                                    break;
                                }
                            }
                        }
                    }
                }
                self.expect_punct(")")?;
            }
            let end = self.tokens[self.pos.saturating_sub(1)].span;
            caps.push(CapReq {
                resource,
                arg,
                constraints,
                span: start.merge(end),
            });
            if !self.eat_punct(",") {
                break;
            }
        }
        self.expect_punct("}")?;
        Ok(caps)
    }
}

/// Extra parser state for tail-expression detection.
impl<'a> Parser<'a> {
    #[allow(dead_code)]
    fn consumed_semicolon_flag(&self) -> bool {
        self.consumed_semicolon
    }
}

fn describe(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Ident(s) => format!("identifier `{s}`"),
        TokenKind::Keyword(s) => format!("keyword `{s}`"),
        TokenKind::Int(n) => format!("integer `{n}`"),
        TokenKind::Number { value, unit } => match unit {
            Some(u) => format!("number `{value}{u}`"),
            None => format!("number `{value}`"),
        },
        TokenKind::Str(_) => "string".to_string(),
        TokenKind::Prefixed { prefix, .. } => format!("`{prefix}\"…\"`"),
        TokenKind::Punct(p) => format!("`{p}`"),
        TokenKind::Eof => "end of file".to_string(),
    }
}

//! Lexer for the `.nox` 48h subset. Never panics on malformed input: an
//! unterminated literal or block comment becomes a diagnostic with a span.

use crate::span::Span;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TokenKind {
    Ident(String),
    Keyword(String),
    Int(i64),
    Number { value: String, unit: Option<String> },
    Str(String),
    /// `path"..."`, `host"..."`, `oci"..."`, `sha256"..."`
    Prefixed { prefix: String, body: String },
    Punct(&'static str),
    Eof,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexError {
    pub code: &'static str,
    pub message: String,
    pub span: Span,
}

pub const KEYWORDS: &[&str] = &[
    "agent",
    "program",
    "fn",
    "let",
    "mut",
    "if",
    "else",
    "match",
    "while",
    "for",
    "in",
    "return",
    "perform",
    "spawn",
    "delegate",
    "await",
    "verify",
    "install",
    "hook",
    "revoke",
    "attenuate",
    "budget",
    "caps",
    "effects",
    "requires",
    "ensures",
    "invariant",
    "session",
    "protocol",
    "principal",
    "package",
    "import",
    "export",
    "type",
    "enum",
    "struct",
    "trait",
    "impl",
    "async",
    "with",
    "think",
    "human",
    "check",
    "timeout",
    "max",
    "as",
    "on",
    "language",
    "at",
    "nox",
    "model",
    "memory",
    "restart",
    "isolation",
    "schema",
    "trust",
    "context",
    "output",
    "goal",
    "true",
    "false",
];

const PUNCT3: &[&str] = &["..."];
const PUNCT2: &[&str] = &["->", "=>", "!=", "<=", ">=", "&&", "||", "::", "=="];

pub fn lex(source: &str) -> Result<Vec<Token>, LexError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let start = i;
        let b = bytes[i];

        // whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // comments
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(LexError {
                    code: "AT1002",
                    message: "unterminated block comment".to_string(),
                    span: Span::new(start, bytes.len()),
                });
            }
            continue;
        }

        // string literals, with optional path/host/oci/sha256 prefix
        if b == b'"' {
            let (body, end) = read_string(source, i)?;
            tokens.push(Token {
                kind: TokenKind::Str(body),
                span: Span::new(start, end),
            });
            i = end;
            continue;
        }
        if b == b'r' && i + 1 < bytes.len() && bytes[i + 1] == b'#' {
            let (body, end) = read_raw_string(source, i)?;
            tokens.push(Token {
                kind: TokenKind::Str(body),
                span: Span::new(start, end),
            });
            i = end;
            continue;
        }

        // identifiers, keywords and prefixed literals
        if b.is_ascii_alphabetic() || b == b'_' {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let word = &source[i..j];
            // prefixed literal: ident immediately followed by a quote
            if j < bytes.len() && bytes[j] == b'"' {
                let (body, end) = read_string(source, j)?;
                tokens.push(Token {
                    kind: TokenKind::Prefixed {
                        prefix: word.to_string(),
                        body,
                    },
                    span: Span::new(start, end),
                });
                i = end;
                continue;
            }
            let kind = if KEYWORDS.contains(&word) {
                TokenKind::Keyword(word.to_string())
            } else {
                TokenKind::Ident(word.to_string())
            };
            tokens.push(Token {
                kind,
                span: Span::new(start, j),
            });
            i = j;
            continue;
        }

        // numbers, with optional unit suffix
        if b.is_ascii_digit() {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let mut is_float = false;
            if j + 1 < bytes.len() && bytes[j] == b'.' && bytes[j + 1].is_ascii_digit() {
                is_float = true;
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
            }
            let value = source[i..j].to_string();
            let mut unit_end = j;
            while unit_end < bytes.len()
                && (bytes[unit_end].is_ascii_alphabetic() || bytes[unit_end] == b'_')
            {
                unit_end += 1;
            }
            let unit = if unit_end > j {
                Some(source[j..unit_end].to_string())
            } else {
                None
            };
            let kind = if unit.is_some() || is_float {
                TokenKind::Number { value, unit }
            } else {
                TokenKind::Int(value.parse().unwrap_or(0))
            };
            tokens.push(Token {
                kind,
                span: Span::new(start, unit_end),
            });
            i = unit_end;
            continue;
        }

        // punctuation, longest match first
        let rest = &source[i..];
        let mut matched = None;
        for p in PUNCT3 {
            if rest.starts_with(p) {
                matched = Some(*p);
                break;
            }
        }
        if matched.is_none() {
            for p in PUNCT2 {
                if rest.starts_with(p) {
                    matched = Some(*p);
                    break;
                }
            }
        }
        if matched.is_none() {
            let ch = rest.chars().next().unwrap();
            if "(){}[],;:.=<>!+-*/%|&?@#".contains(ch) {
                matched = Some(match ch {
                    '(' => "(",
                    ')' => ")",
                    '{' => "{",
                    '}' => "}",
                    '[' => "[",
                    ']' => "]",
                    ',' => ",",
                    ';' => ";",
                    ':' => ":",
                    '.' => ".",
                    '=' => "=",
                    '<' => "<",
                    '>' => ">",
                    '!' => "!",
                    '+' => "+",
                    '-' => "-",
                    '*' => "*",
                    '/' => "/",
                    '%' => "%",
                    '|' => "|",
                    '&' => "&",
                    '?' => "?",
                    '@' => "@",
                    '#' => "#",
                    _ => unreachable!(),
                });
            }
        }
        match matched {
            Some(p) => {
                let end = i + p.len();
                tokens.push(Token {
                    kind: TokenKind::Punct(p),
                    span: Span::new(start, end),
                });
                i = end;
            }
            None => {
                return Err(LexError {
                    code: "AT1001",
                    message: format!("unexpected character {rest:?}"),
                    span: Span::new(i, i + 1),
                });
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(bytes.len(), bytes.len()),
    });
    Ok(tokens)
}

fn read_string(source: &str, quote_at: usize) -> Result<(String, usize), LexError> {
    let bytes = source.as_bytes();
    let mut i = quote_at + 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' if i + 1 < bytes.len() => {
                let escaped = bytes[i + 1];
                out.push(match escaped {
                    b'n' => '\n',
                    b't' => '\t',
                    b'"' => '"',
                    b'\\' => '\\',
                    other => other as char,
                });
                i += 2;
            }
            _ => {
                let ch = source[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(LexError {
        code: "AT1003",
        message: "unterminated string literal".to_string(),
        span: Span::new(quote_at, bytes.len()),
    })
}

fn read_raw_string(source: &str, at: usize) -> Result<(String, usize), LexError> {
    // r#"..."#
    let bytes = source.as_bytes();
    let mut i = at + 2;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'"' && i + 1 < bytes.len() && bytes[i + 1] == b'#' {
            return Ok((out, i + 2));
        }
        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(LexError {
        code: "AT1004",
        message: "unterminated raw string literal".to_string(),
        span: Span::new(at, bytes.len()),
    })
}

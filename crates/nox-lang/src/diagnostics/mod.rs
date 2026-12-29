//! Structured diagnostics: stable codes, spans, fixes, and a deterministic
//! renderer. The same program rendered twice is byte-identical, so snapshots
//! are meaningful and Thinking can diff a diagnostic between runs.

use serde::{Deserialize, Serialize};

use crate::span::Span;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
    Note,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub span: Span,
    /// Related locations: the grant that was exceeded, the previous version, etc.
    pub related: Vec<Related>,
    /// Suggested fix, already in machine-readable form.
    pub fix: Option<String>,
    /// Audit reference, when a capability decision produced this diagnostic.
    pub audit: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Related {
    pub message: String,
    pub span: Option<Span>,
}

impl Diagnostic {
    pub fn error(code: impl Into<String>, message: impl Into<String>, span: Span) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            message: message.into(),
            span,
            related: Vec::new(),
            fix: None,
            audit: None,
        }
    }

    pub fn warning(code: impl Into<String>, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            ..Self::error(code, message, span)
        }
    }

    pub fn with_fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }

    pub fn with_related(mut self, message: impl Into<String>, span: Option<Span>) -> Self {
        self.related.push(Related {
            message: message.into(),
            span,
        });
        self
    }

    pub fn with_audit(mut self, audit: impl Into<String>) -> Self {
        self.audit = Some(audit.into());
        self
    }

    /// Text rendering. Deliberately simple and stable: code, message, a caret
    /// line under the offending bytes, then related notes, fix and audit.
    pub fn render(&self, source: &str, file: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let severity = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Note => "note",
        };
        let mut out = format!(
            "{severity}[{}]: {}\n  --> {file}:{line}:{col}\n",
            self.code, self.message
        );

        let line_text = source
            .lines()
            .nth((line - 1) as usize)
            .unwrap_or_default()
            .replace('\t', "    ");
        let width = self.span.len().max(1) as usize;
        // The gutter is `{line:>3} | `; the caret line reuses its exact width so
        // the caret cannot drift with the line number.
        let gutter = format!("{line:>3} | ");
        let caret_pad = " ".repeat((col - 1) as usize);
        let available = line_text.chars().count().saturating_sub(col as usize - 1);
        let carets = "^".repeat(width.min(available).max(1));
        out.push_str(&format!("{}|\n", " ".repeat(gutter.len() - 2)));
        out.push_str(&format!("{gutter}{line_text}\n"));
        out.push_str(&format!("{}{caret_pad}{carets}\n", " ".repeat(gutter.len())));
        for rel in &self.related {
            out.push_str(&format!("   = {}\n", rel.message));
        }
        if let Some(fix) = &self.fix {
            out.push_str(&format!("   = fix: {fix}\n"));
        }
        if let Some(audit) = &self.audit {
            out.push_str(&format!("   = audit: {audit}\n"));
        }
        out
    }

    /// JSON form for Thinking to repair against.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Diagnostics plus warnings, in a fixed order (by span, then code).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Diagnostics {
    pub items: Vec<Diagnostic>,
}

impl Diagnostics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, diagnostic: Diagnostic) {
        self.items.push(diagnostic);
    }

    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }

    pub fn sort(&mut self) {
        self.items.sort_by(|a, b| {
            a.span
                .start
                .cmp(&b.span.start)
                .then(a.span.end.cmp(&b.span.end))
                .then(a.code.cmp(&b.code))
        });
    }

    pub fn render(&self, source: &str, file: &str) -> String {
        let mut sorted = self.clone();
        sorted.sort();
        sorted
            .items
            .iter()
            .map(|d| d.render(source, file))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Diagnostic codes with their meaning. Codes are ABI: never renumber.
pub fn code_meaning(code: &str) -> Option<&'static str> {
    Some(match code {
        "AT1001" => "unexpected character",
        "AT1002" => "unterminated block comment",
        "AT1003" => "unterminated string literal",
        "AT1004" => "unterminated raw string literal",
        "AT1010" => "expected punctuation",
        "AT1011" => "expected keyword",
        "AT1012" => "expected identifier",
        "AT1013" => "expected language name",
        "AT1014" => "expected language version",
        "AT1015" => "missing language header",
        "AT1016" => "expected item declaration",
        "AT1017" => "expected import path",
        "AT1018" => "unknown agent field",
        "AT1020" => "unexpected end of file",
        "AT1030" => "expected expression",
        "AT1031" => "malformed delegate",
        "AT1032" => "unexpected keyword",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;

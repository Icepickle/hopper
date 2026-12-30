//! Scope-agnostic recursive-descent parser for the Hopper Test DSL
//! (`docs/test-dsl-specification.md`).

use std::collections::HashSet;

use hopper_core::{
    AssertionRule, DurationMatcher, ExtractFormat, ExtractRule, NumericMatcher, ReturnExpr,
    StatusMatcher, StringMatcher, TestExpr, TestVarBinding, ValueMatcher,
};

use crate::ScriptDiagnostic;
use crate::lexer::{ScriptSpan, Token, TokenKind, tokenize};

/// Reserved DSL keywords that cannot be used as `define` case names, `ctx_param` names, or
/// `as <alias>` identifiers.
pub(crate) fn is_reserved_identifier(name: &str) -> bool {
    matches!(
        name,
        "define"
            | "end"
            | "when"
            | "use"
            | "with"
            | "as"
            | "return"
            | "expect"
            | "extract"
            | "secret"
            | "true"
            | "false"
            | "null"
            | "exists"
            | "notExists"
            | "notNull"
            | "contains"
            | "startsWith"
            | "endsWith"
            | "matches"
    )
}

/// Unresolved parsed representation of a DSL script prior to scope & downward-only validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedScript {
    pub inline_assertions: Vec<(AssertionRule, ScriptSpan)>,
    pub inline_extractions: Vec<ParsedExtractBlock>,
    pub cases: Vec<ParsedTestCase>,
    pub entrypoints: Vec<ParsedInvocation>,
}

/// Unresolved top-level `extract(<format>) { ... } [as <alias>]` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExtractBlock {
    pub format: ExtractFormat,
    pub entries: Vec<(ExtractRule, ScriptSpan)>,
    pub alias: Option<String>,
    pub span: ScriptSpan,
}

/// Unresolved `define <name>(<ctx_param>) ... end` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTestCase {
    pub name: String,
    pub ctx_param: String,
    pub span: ScriptSpan,
    pub steps: Vec<ParsedStep>,
    pub return_value: Option<(ReturnExpr, ScriptSpan)>,
}

/// Unresolved top-level `when` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInvocation {
    pub target: String,
    pub with: Vec<TestVarBinding>,
    pub alias: Option<String>,
    pub span: ScriptSpan,
}

/// Unresolved executable step inside a `define` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedStep {
    When {
        target: String,
        with: Vec<TestVarBinding>,
        alias: Option<String>,
        span: ScriptSpan,
    },
    UseRequest {
        target: String,
        with: Vec<TestVarBinding>,
        span: ScriptSpan,
    },
    WithOverrides {
        entries: Vec<TestVarBinding>,
        span: ScriptSpan,
    },
    Expect {
        assertions: Vec<(AssertionRule, ScriptSpan)>,
        span: ScriptSpan,
    },
    Extract {
        format: ExtractFormat,
        entries: Vec<(ExtractRule, ScriptSpan)>,
        alias: Option<String>,
        span: ScriptSpan,
    },
}

/// Parses Hopper Test DSL source text into a scope-agnostic [`ParsedScript`].
///
/// Scope enforcement (e.g., rejecting Request-only `expect`/`extract`/`with` at Folder or
/// Collection scope) is performed uniformly by [`crate::compile_script`] and
/// [`crate::validate_collection_tests`].
pub fn parse_dsl(source: &str) -> Result<ParsedScript, Vec<ScriptDiagnostic>> {
    let tokens = tokenize(source).map_err(|err| {
        vec![ScriptDiagnostic {
            span: Some(err.span),
            message: err.message,
        }]
    })?;
    let mut parser = Parser { tokens, pos: 0 };
    parser.parse_script()
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

type ParsedExtractExpr = (ExtractFormat, Vec<(ExtractRule, ScriptSpan)>);
type ParsedExtractStmt = (
    ExtractFormat,
    Vec<(ExtractRule, ScriptSpan)>,
    Option<String>,
);

impl Parser {
    fn cur(&self) -> &Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn peek(&self, offset: usize) -> &Token {
        let idx = (self.pos + offset).min(self.tokens.len() - 1);
        &self.tokens[idx]
    }

    fn advance(&mut self) -> Token {
        let tok = self.cur().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err_here(&self, message: impl Into<String>) -> ScriptDiagnostic {
        ScriptDiagnostic {
            span: Some(self.cur().span),
            message: message.into(),
        }
    }

    fn is_ident(&self, kw: &str) -> bool {
        matches!(&self.cur().kind, TokenKind::Ident(s) if s == kw)
    }

    fn expect_kind(
        &mut self,
        expected: &TokenKind,
        label: &str,
    ) -> Result<ScriptSpan, ScriptDiagnostic> {
        if &self.cur().kind == expected {
            Ok(self.advance().span)
        } else {
            Err(self.err_here(format!("expected {label}")))
        }
    }

    fn expect_ident(&mut self, label: &str) -> Result<(String, ScriptSpan), ScriptDiagnostic> {
        match &self.cur().kind {
            TokenKind::Ident(s) => {
                let s = s.clone();
                let span = self.advance().span;
                Ok((s, span))
            }
            _ => Err(self.err_here(format!("expected {label}"))),
        }
    }

    fn expect_user_ident(&mut self, label: &str) -> Result<(String, ScriptSpan), ScriptDiagnostic> {
        let (name, span) = self.expect_ident(label)?;
        if is_reserved_identifier(&name) {
            return Err(ScriptDiagnostic {
                span: Some(span),
                message: format!("'{name}' is a reserved keyword and cannot be used as {label}"),
            });
        }
        Ok((name, span))
    }

    fn expect_string(&mut self, label: &str) -> Result<(String, ScriptSpan), ScriptDiagnostic> {
        match &self.cur().kind {
            TokenKind::String(s) => {
                let s = s.clone();
                let span = self.advance().span;
                Ok((s, span))
            }
            _ => Err(self.err_here(format!("expected {label}"))),
        }
    }

    fn expect_key_name(&mut self, label: &str) -> Result<(String, ScriptSpan), ScriptDiagnostic> {
        match &self.cur().kind {
            TokenKind::Ident(s) | TokenKind::String(s) => {
                let s = s.clone();
                let span = self.advance().span;
                Ok((s, span))
            }
            _ => Err(self.err_here(format!("expected {label}"))),
        }
    }

    fn expect_target_ref(&mut self) -> Result<(String, ScriptSpan), ScriptDiagnostic> {
        match &self.cur().kind {
            TokenKind::String(s) | TokenKind::Ident(s) | TokenKind::Uuid(s) => {
                let s = s.clone();
                let span = self.advance().span;
                Ok((s, span))
            }
            _ => Err(self.err_here("expected target name, path, or UUID")),
        }
    }

    fn parse_script(&mut self) -> Result<ParsedScript, Vec<ScriptDiagnostic>> {
        let mut inline_assertions = Vec::new();
        let mut inline_extractions = Vec::new();
        let mut cases = Vec::new();
        let mut entrypoints = Vec::new();
        let mut errors = Vec::new();

        while self.cur().kind != TokenKind::Eof {
            if self.is_ident("define") {
                match self.parse_test_case_def() {
                    Ok(case) => cases.push(case),
                    Err(err) => {
                        errors.push(err);
                        self.recover_to_top_level();
                    }
                }
            } else if self.is_ident("when") {
                match self.parse_when_invocation() {
                    Ok(inv) => entrypoints.push(inv),
                    Err(err) => {
                        errors.push(err);
                        self.recover_to_top_level();
                    }
                }
            } else if self.is_ident("expect") {
                match self.parse_expect_stmt() {
                    Ok(rules) => inline_assertions.extend(rules),
                    Err(err) => {
                        errors.push(err);
                        self.recover_to_top_level();
                    }
                }
            } else if self.is_ident("extract") {
                let span = self.cur().span;
                match self.parse_extract_stmt() {
                    Ok((format, entries, alias)) => inline_extractions.push(ParsedExtractBlock {
                        format,
                        entries,
                        alias,
                        span,
                    }),
                    Err(err) => {
                        errors.push(err);
                        self.recover_to_top_level();
                    }
                }
            } else {
                errors.push(
                    self.err_here("expected 'define', 'when', 'expect', or 'extract' at top level"),
                );
                self.advance();
                self.recover_to_top_level();
            }
        }

        if errors.is_empty() {
            Ok(ParsedScript {
                inline_assertions,
                inline_extractions,
                cases,
                entrypoints,
            })
        } else {
            Err(errors)
        }
    }

    fn recover_to_top_level(&mut self) {
        while self.cur().kind != TokenKind::Eof {
            if self.is_ident("define")
                || self.is_ident("when")
                || self.is_ident("expect")
                || self.is_ident("extract")
            {
                return;
            }
            self.advance();
        }
    }

    fn parse_test_case_def(&mut self) -> Result<ParsedTestCase, ScriptDiagnostic> {
        let start_span = self.advance().span; // consume 'define'
        let (name, _) = self.expect_user_ident("test case name")?;
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let ctx_param = if self.cur().kind == TokenKind::RParen {
            "ctx".to_owned()
        } else {
            self.expect_user_ident("context parameter name")?.0
        };
        self.expect_kind(&TokenKind::RParen, "')'")?;

        let mut steps = Vec::new();
        let mut return_value = None;

        while !self.is_ident("end") && self.cur().kind != TokenKind::Eof {
            if return_value.is_some() {
                return Err(self.err_here("'return' must be the final statement before 'end'"));
            }
            if self.is_ident("when") {
                let inv = self.parse_when_invocation()?;
                steps.push(ParsedStep::When {
                    target: inv.target,
                    with: inv.with,
                    alias: inv.alias,
                    span: inv.span,
                });
            } else if self.is_ident("use") {
                steps.push(self.parse_use_stmt()?);
            } else if self.is_ident("with") {
                let span = self.cur().span;
                let entries = self.parse_with_clause()?;
                steps.push(ParsedStep::WithOverrides { entries, span });
            } else if self.is_ident("expect") {
                let span = self.cur().span;
                let assertions = self.parse_expect_stmt()?;
                steps.push(ParsedStep::Expect { assertions, span });
            } else if self.is_ident("extract") {
                let span = self.cur().span;
                let (format, entries, alias) = self.parse_extract_stmt()?;
                steps.push(ParsedStep::Extract {
                    format,
                    entries,
                    alias,
                    span,
                });
            } else if self.is_ident("return") {
                let span = self.advance().span;
                let expr = self.parse_return_expr()?;
                return_value = Some((expr, span));
            } else {
                return Err(self.err_here(
                    "expected 'when', 'use', 'with', 'expect', 'extract', 'return', or 'end'",
                ));
            }
        }

        if !self.is_ident("end") {
            return Err(ScriptDiagnostic {
                span: Some(start_span),
                message: format!("unterminated 'define {name}' block (missing 'end')"),
            });
        }
        self.advance(); // consume 'end'

        Ok(ParsedTestCase {
            name,
            ctx_param,
            span: start_span,
            steps,
            return_value,
        })
    }

    fn parse_when_invocation(&mut self) -> Result<ParsedInvocation, ScriptDiagnostic> {
        let span = self.advance().span; // consume 'when'
        let (target, _) = self.expect_target_ref()?;
        let with = if self.is_ident("with") {
            self.parse_with_clause()?
        } else {
            Vec::new()
        };
        let alias = if self.is_ident("as") {
            self.advance();
            Some(self.expect_user_ident("alias identifier")?.0)
        } else {
            None
        };
        Ok(ParsedInvocation {
            target,
            with,
            alias,
            span,
        })
    }

    fn parse_use_stmt(&mut self) -> Result<ParsedStep, ScriptDiagnostic> {
        let span = self.advance().span; // consume 'use'
        let (target, _) = self.expect_target_ref()?;
        let with = if self.is_ident("with") {
            self.parse_with_clause()?
        } else {
            Vec::new()
        };
        Ok(ParsedStep::UseRequest { target, with, span })
    }

    fn parse_with_clause(&mut self) -> Result<Vec<TestVarBinding>, ScriptDiagnostic> {
        self.advance(); // consume 'with'
        self.parse_object_entries()
    }

    fn parse_object_entries(&mut self) -> Result<Vec<TestVarBinding>, ScriptDiagnostic> {
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut entries = Vec::new();
        while self.cur().kind != TokenKind::RBrace && self.cur().kind != TokenKind::Eof {
            let (key, _) = self.expect_key_name("entry key")?;
            self.expect_kind(&TokenKind::Colon, "':'")?;
            let value = self.parse_expr()?;
            entries.push(TestVarBinding { key, value });
            if self.cur().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Ok(entries)
    }

    fn parse_return_expr(&mut self) -> Result<ReturnExpr, ScriptDiagnostic> {
        if self.is_ident("extract") {
            let (format, entries) = self.parse_extract_expr()?;
            Ok(ReturnExpr::Extract {
                format,
                entries: entries.into_iter().map(|(r, _)| r).collect(),
            })
        } else if self.cur().kind == TokenKind::LBrace {
            let entries = self.parse_object_entries()?;
            Ok(ReturnExpr::Object { entries })
        } else {
            Err(self.err_here("expected 'extract(...)' or '{ ... }' after 'return'"))
        }
    }

    fn parse_extract_stmt(&mut self) -> Result<ParsedExtractStmt, ScriptDiagnostic> {
        let (format, entries) = self.parse_extract_expr()?;
        let alias = if self.is_ident("as") {
            self.advance();
            Some(self.expect_user_ident("alias identifier")?.0)
        } else {
            None
        };
        Ok((format, entries, alias))
    }

    fn parse_extract_expr(&mut self) -> Result<ParsedExtractExpr, ScriptDiagnostic> {
        self.advance(); // consume 'extract'
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let (fmt_str, fmt_span) =
            self.expect_ident("extract format ('json', 'xml', or 'header')")?;
        let format = match fmt_str.as_str() {
            "json" => ExtractFormat::Json,
            "xml" => ExtractFormat::Xml,
            "header" => ExtractFormat::Header,
            other => {
                return Err(ScriptDiagnostic {
                    span: Some(fmt_span),
                    message: format!(
                        "unsupported extract format '{other}' (expected 'json', 'xml', or 'header')"
                    ),
                });
            }
        };
        self.expect_kind(&TokenKind::RParen, "')'")?;
        self.expect_kind(&TokenKind::LBrace, "'{'")?;

        let mut entries = Vec::new();
        while self.cur().kind != TokenKind::RBrace && self.cur().kind != TokenKind::Eof {
            let entry_span = self.cur().span;
            let secret = if self.is_ident("secret") && self.peek(1).kind != TokenKind::Colon {
                self.advance();
                true
            } else {
                false
            };
            let (key, _) = self.expect_key_name("extraction key name")?;
            self.expect_kind(&TokenKind::Colon, "':'")?;
            let (path, _) = self.expect_string("extraction path string")?;
            entries.push((ExtractRule { key, path, secret }, entry_span));
            if self.cur().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Ok((format, entries))
    }

    fn parse_expect_stmt(&mut self) -> Result<Vec<(AssertionRule, ScriptSpan)>, ScriptDiagnostic> {
        let expect_span = self.advance().span; // consume 'expect'
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut rules = Vec::new();
        let mut seen_singular: HashSet<&'static str> = HashSet::new();

        while self.cur().kind != TokenKind::RBrace && self.cur().kind != TokenKind::Eof {
            let (field, field_span) = self.expect_ident("expect field name")?;
            self.expect_kind(&TokenKind::Colon, "':'")?;

            match field.as_str() {
                "code" => {
                    if !seen_singular.insert("code") {
                        return Err(ScriptDiagnostic {
                            span: Some(field_span),
                            message: "duplicate 'code' field in the same 'expect' block (use a separate 'expect { ... }' block if needed)".to_owned(),
                        });
                    }
                    let matcher = self.parse_status_matcher()?;
                    rules.push((AssertionRule::StatusCode { matcher }, field_span));
                }
                "contentType" => {
                    if !seen_singular.insert("contentType") {
                        return Err(ScriptDiagnostic {
                            span: Some(field_span),
                            message: "duplicate 'contentType' field in the same 'expect' block (use a separate 'expect { ... }' block if needed)".to_owned(),
                        });
                    }
                    let matcher = self.parse_string_matcher()?;
                    rules.push((AssertionRule::ContentType { matcher }, field_span));
                }
                "size" => {
                    if !seen_singular.insert("size") {
                        return Err(ScriptDiagnostic {
                            span: Some(field_span),
                            message: "duplicate 'size' field in the same 'expect' block (use a separate 'expect { ... }' block if needed)".to_owned(),
                        });
                    }
                    let matcher = self.parse_numeric_matcher()?;
                    rules.push((AssertionRule::BodySize { matcher }, field_span));
                }
                "duration" => {
                    if !seen_singular.insert("duration") {
                        return Err(ScriptDiagnostic {
                            span: Some(field_span),
                            message: "duplicate 'duration' field in the same 'expect' block (use a separate 'expect { ... }' block if needed)".to_owned(),
                        });
                    }
                    let matcher = self.parse_duration_matcher()?;
                    rules.push((AssertionRule::DurationMs { matcher }, field_span));
                }
                "headers" => {
                    rules.extend(self.parse_headers_expect()?);
                }
                "json" => {
                    rules.extend(self.parse_path_expect_map(false)?);
                }
                "xml" => {
                    rules.extend(self.parse_path_expect_map(true)?);
                }
                other => {
                    return Err(ScriptDiagnostic {
                        span: Some(field_span),
                        message: format!(
                            "unknown expect field '{other}' (expected code, contentType, size, duration, headers, json, or xml)"
                        ),
                    });
                }
            }

            if self.cur().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }

        self.expect_kind(&TokenKind::RBrace, "'}'")?;
        if rules.is_empty() {
            return Err(ScriptDiagnostic {
                span: Some(expect_span),
                message: "'expect' block must contain at least one assertion field".to_owned(),
            });
        }
        Ok(rules)
    }

    fn parse_status_matcher(&mut self) -> Result<StatusMatcher, ScriptDiagnostic> {
        if self.cur().kind == TokenKind::LBracket {
            self.advance();
            let mut codes = Vec::new();
            while self.cur().kind != TokenKind::RBracket && self.cur().kind != TokenKind::Eof {
                codes.push(self.expect_u16("HTTP status code")?);
                if self.cur().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RBracket, "']'")?;
            return Ok(StatusMatcher::OneOf(codes));
        }

        let first = self.expect_u16("HTTP status code")?;
        if self.cur().kind == TokenKind::DotDot {
            self.advance();
            let second = self.expect_u16("upper HTTP status code")?;
            Ok(StatusMatcher::Range {
                min: first,
                max: second,
            })
        } else {
            Ok(StatusMatcher::Exact(first))
        }
    }

    fn parse_string_matcher(&mut self) -> Result<StringMatcher, ScriptDiagnostic> {
        if self.cur().kind == TokenKind::EqEq {
            self.advance();
            return Ok(StringMatcher::Equals(self.parse_expr()?));
        }
        if self.is_ident("contains") {
            self.advance();
            return Ok(StringMatcher::Contains(self.parse_expr()?));
        }
        if self.is_ident("startsWith") {
            self.advance();
            return Ok(StringMatcher::StartsWith(self.parse_expr()?));
        }
        if self.is_ident("endsWith") {
            self.advance();
            return Ok(StringMatcher::EndsWith(self.parse_expr()?));
        }
        if self.is_ident("matches") {
            self.advance();
            let (pat, _) = self.expect_string("regex pattern string")?;
            return Ok(StringMatcher::Matches(pat));
        }
        // Bare expression on `contentType` is media-type substring shorthand (`contains`).
        Ok(StringMatcher::Contains(self.parse_expr()?))
    }

    fn parse_numeric_matcher(&mut self) -> Result<NumericMatcher, ScriptDiagnostic> {
        if self.cur().kind == TokenKind::LBrace {
            self.advance();
            let mut min = None;
            let mut max = None;
            while self.cur().kind != TokenKind::RBrace && self.cur().kind != TokenKind::Eof {
                let (bound, span) = self.expect_ident("'min' or 'max'")?;
                self.expect_kind(&TokenKind::Colon, "':'")?;
                let val = self.expect_i64("integer byte size")?;
                match bound.as_str() {
                    "min" => min = Some(val),
                    "max" => max = Some(val),
                    other => {
                        return Err(ScriptDiagnostic {
                            span: Some(span),
                            message: format!(
                                "unknown size bound '{other}' (expected 'min' or 'max')"
                            ),
                        });
                    }
                }
                if self.cur().kind == TokenKind::Comma {
                    self.advance();
                } else {
                    break;
                }
            }
            self.expect_kind(&TokenKind::RBrace, "'}'")?;
            if min.is_none() && max.is_none() {
                return Err(self.err_here("size bounds object must specify 'min' and/or 'max'"));
            }
            return Ok(NumericMatcher::Bounds { min, max });
        }

        match self.cur().kind {
            TokenKind::EqEq => {
                self.advance();
                Ok(NumericMatcher::Equals(self.expect_i64("integer")?))
            }
            TokenKind::BangEq => {
                self.advance();
                Ok(NumericMatcher::NotEquals(self.expect_i64("integer")?))
            }
            TokenKind::Lt => {
                self.advance();
                Ok(NumericMatcher::LessThan(self.expect_i64("integer")?))
            }
            TokenKind::LtEq => {
                self.advance();
                Ok(NumericMatcher::LessOrEqual(self.expect_i64("integer")?))
            }
            TokenKind::Gt => {
                self.advance();
                Ok(NumericMatcher::GreaterThan(self.expect_i64("integer")?))
            }
            TokenKind::GtEq => {
                self.advance();
                Ok(NumericMatcher::GreaterOrEqual(self.expect_i64("integer")?))
            }
            _ => Ok(NumericMatcher::Equals(
                self.expect_i64("integer byte size")?,
            )),
        }
    }

    fn parse_duration_matcher(&mut self) -> Result<DurationMatcher, ScriptDiagnostic> {
        match self.cur().kind {
            TokenKind::Lt => {
                self.advance();
                Ok(DurationMatcher::LessThanMs(self.expect_duration_ms()?))
            }
            TokenKind::LtEq => {
                self.advance();
                Ok(DurationMatcher::LessOrEqualMs(self.expect_duration_ms()?))
            }
            TokenKind::Gt => {
                self.advance();
                Ok(DurationMatcher::GreaterThanMs(self.expect_duration_ms()?))
            }
            TokenKind::GtEq => {
                self.advance();
                Ok(DurationMatcher::GreaterOrEqualMs(
                    self.expect_duration_ms()?,
                ))
            }
            _ => Ok(DurationMatcher::LessOrEqualMs(self.expect_duration_ms()?)),
        }
    }

    fn parse_headers_expect(
        &mut self,
    ) -> Result<Vec<(AssertionRule, ScriptSpan)>, ScriptDiagnostic> {
        self.expect_kind(&TokenKind::LBracket, "'['")?;
        let mut out = Vec::new();
        while self.cur().kind != TokenKind::RBracket && self.cur().kind != TokenKind::Eof {
            let span = self.cur().span;
            match (&self.cur().kind, &self.peek(1).kind) {
                (TokenKind::Ident(_), TokenKind::Colon)
                | (TokenKind::String(_), TokenKind::Colon) => {
                    let (name, _) = self.expect_key_name("header name")?;
                    self.advance(); // consume ':'
                    let matcher = self.parse_value_matcher()?;
                    out.push((AssertionRule::Header { name, matcher }, span));
                }
                (TokenKind::String(_), _) => {
                    let (raw, _) = self.expect_string("header assertion string")?;
                    let rule = if let Some((name, expected)) = raw.split_once('=') {
                        AssertionRule::Header {
                            name: name.trim().to_owned(),
                            matcher: ValueMatcher::Equals(TestExpr::String(expected.to_owned())),
                        }
                    } else {
                        AssertionRule::Header {
                            name: raw.trim().to_owned(),
                            matcher: ValueMatcher::Exists,
                        }
                    };
                    out.push((rule, span));
                }
                _ => {
                    return Err(self.err_here(
                        "expected header entry ('HeaderName', 'HeaderName=val', or HeaderName: matcher)",
                    ));
                }
            }
            if self.cur().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect_kind(&TokenKind::RBracket, "']'")?;
        Ok(out)
    }

    fn parse_path_expect_map(
        &mut self,
        is_xml: bool,
    ) -> Result<Vec<(AssertionRule, ScriptSpan)>, ScriptDiagnostic> {
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut out = Vec::new();
        while self.cur().kind != TokenKind::RBrace && self.cur().kind != TokenKind::Eof {
            let (path, span) = self.expect_string(if is_xml {
                "XPath string"
            } else {
                "JSONPath string"
            })?;
            self.expect_kind(&TokenKind::Colon, "':'")?;
            let matcher = self.parse_value_matcher()?;
            let rule = if is_xml {
                AssertionRule::XmlPath { path, matcher }
            } else {
                AssertionRule::JsonPath { path, matcher }
            };
            out.push((rule, span));
            if self.cur().kind == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Ok(out)
    }

    fn parse_value_matcher(&mut self) -> Result<ValueMatcher, ScriptDiagnostic> {
        if self.is_ident("exists") {
            self.advance();
            return Ok(ValueMatcher::Exists);
        }
        if self.is_ident("notExists") {
            self.advance();
            return Ok(ValueMatcher::NotExists);
        }
        if self.is_ident("null") {
            self.advance();
            return Ok(ValueMatcher::IsNull);
        }
        if self.is_ident("notNull") {
            self.advance();
            return Ok(ValueMatcher::NotNull);
        }
        if self.is_ident("contains") {
            self.advance();
            return Ok(ValueMatcher::Contains(self.parse_expr()?));
        }
        if self.is_ident("startsWith") {
            self.advance();
            return Ok(ValueMatcher::StartsWith(self.parse_expr()?));
        }
        if self.is_ident("endsWith") {
            self.advance();
            return Ok(ValueMatcher::EndsWith(self.parse_expr()?));
        }
        if self.is_ident("matches") {
            self.advance();
            let (pat, _) = self.expect_string("regex pattern string")?;
            return Ok(ValueMatcher::Matches(pat));
        }

        match self.cur().kind {
            TokenKind::EqEq => {
                self.advance();
                Ok(ValueMatcher::Equals(self.parse_expr()?))
            }
            TokenKind::BangEq => {
                self.advance();
                Ok(ValueMatcher::NotEquals(self.parse_expr()?))
            }
            TokenKind::Lt => {
                self.advance();
                Ok(ValueMatcher::LessThan(self.parse_expr()?))
            }
            TokenKind::LtEq => {
                self.advance();
                Ok(ValueMatcher::LessOrEqual(self.parse_expr()?))
            }
            TokenKind::Gt => {
                self.advance();
                Ok(ValueMatcher::GreaterThan(self.parse_expr()?))
            }
            TokenKind::GtEq => {
                self.advance();
                Ok(ValueMatcher::GreaterOrEqual(self.parse_expr()?))
            }
            _ => Ok(ValueMatcher::Equals(self.parse_expr()?)),
        }
    }

    fn parse_expr(&mut self) -> Result<TestExpr, ScriptDiagnostic> {
        match &self.cur().kind {
            TokenKind::String(s) => {
                let s = s.clone();
                self.advance();
                Ok(TestExpr::String(s))
            }
            TokenKind::Integer(i) => {
                let i = *i;
                self.advance();
                Ok(TestExpr::Integer(i))
            }
            TokenKind::Number(n) => {
                let n = n.clone();
                self.advance();
                Ok(TestExpr::Number(n))
            }
            TokenKind::Ident(s) if s == "true" => {
                self.advance();
                Ok(TestExpr::Bool(true))
            }
            TokenKind::Ident(s) if s == "false" => {
                self.advance();
                Ok(TestExpr::Bool(false))
            }
            TokenKind::Ident(s) if s == "null" => {
                self.advance();
                Ok(TestExpr::Null)
            }
            TokenKind::Ident(_) => {
                let (first, span) = self.expect_ident("context path")?;
                if self.cur().kind != TokenKind::Dot {
                    return Err(ScriptDiagnostic {
                        span: Some(span),
                        message: format!(
                            "unexpected identifier '{first}' (wrap literal strings in quotes, or use 'ctx.<key>' for context paths)"
                        ),
                    });
                }
                let mut segments = vec![first];
                while self.cur().kind == TokenKind::Dot {
                    self.advance();
                    let (seg, _) = self.expect_ident("context path segment")?;
                    segments.push(seg);
                }
                Ok(TestExpr::CtxPath(segments))
            }
            _ => {
                Err(self.err_here("expected expression (string, number, bool, null, or ctx.<key>)"))
            }
        }
    }

    fn expect_u16(&mut self, label: &str) -> Result<u16, ScriptDiagnostic> {
        let span = self.cur().span;
        match self.cur().kind {
            TokenKind::Integer(n) => {
                self.advance();
                u16::try_from(n).map_err(|_| ScriptDiagnostic {
                    span: Some(span),
                    message: format!("{label} '{n}' out of u16 range (0..=65535)"),
                })
            }
            _ => Err(self.err_here(format!("expected {label}"))),
        }
    }

    fn expect_i64(&mut self, label: &str) -> Result<i64, ScriptDiagnostic> {
        match self.cur().kind {
            TokenKind::Integer(n) => {
                self.advance();
                Ok(n)
            }
            _ => Err(self.err_here(format!("expected {label}"))),
        }
    }

    fn expect_duration_ms(&mut self) -> Result<u64, ScriptDiagnostic> {
        match self.cur().kind {
            TokenKind::DurationMs(ms) => {
                self.advance();
                Ok(ms)
            }
            _ => Err(self.err_here("expected duration literal (e.g., 500ms or 2s)")),
        }
    }
}

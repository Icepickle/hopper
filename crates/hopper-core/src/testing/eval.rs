//! Secret-safe assertion & extraction evaluators and in-memory [`TestContext`].

use std::collections::BTreeMap;

use regex_lite::Regex;
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroize;

use crate::env::{ResolvedEnvironment, ResolvedValue, RuntimeOverrides};
use crate::execution::HttpResponse;
use crate::secrets::SecretText;
use crate::template::expand_template;

use super::query::{
    QueryError, XmlDocument, query_json_path, query_xml_path, validate_json_path, validate_xml_path,
};
use super::{
    AssertionResult, AssertionRule, DurationMatcher, ExtractFormat, ExtractRule, NumericMatcher,
    StatusMatcher, StringMatcher, TestExpr, ValueMatcher,
};

/// Returns `true` for response headers carrying credentials/session secrets that must always be
/// secret-tainted when extracted and redacted in assertion diffs.
#[must_use]
pub fn is_sensitive_response_header(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("set-cookie")
        || trimmed.eq_ignore_ascii_case("set-cookie2")
        || trimmed.eq_ignore_ascii_case("authorization")
        || trimmed.eq_ignore_ascii_case("proxy-authorization")
}

/// In-memory test execution context (`ctx`) holding top-level and `as <alias>` namespaced values.
///
/// Secret entries remain [`ResolvedValue::Secret`] (`SecretText`), zeroize on drop, and redact
/// automatically in `Debug`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestContext {
    values: BTreeMap<String, ResolvedValue>,
    namespaces: BTreeMap<String, BTreeMap<String, ResolvedValue>>,
}

impl TestContext {
    /// Creates an empty test context.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a top-level plain value in `ctx`.
    pub fn insert_plain(&mut self, key: impl Into<String>, value: Option<String>) {
        self.values.insert(key.into(), ResolvedValue::Plain(value));
    }

    /// Inserts or replaces a top-level secret-tainted value in `ctx`.
    pub fn insert_secret(&mut self, key: impl Into<String>, value: Option<SecretText>) {
        self.values.insert(key.into(), ResolvedValue::Secret(value));
    }

    /// Inserts or replaces a top-level [`ResolvedValue`].
    pub fn insert(&mut self, key: impl Into<String>, value: ResolvedValue) {
        self.values.insert(key.into(), value);
    }

    /// Merges all entries from `overrides` into top-level `ctx` (default `when` / `extract` merge).
    pub fn merge(&mut self, overrides: &RuntimeOverrides) {
        for (k, v) in overrides.iter() {
            self.values.insert(k.to_owned(), v.clone());
        }
    }

    /// Stores all entries from `overrides` under `ctx.<alias>.<key>` (`when ... as <alias>`).
    pub fn merge_aliased(&mut self, alias: impl Into<String>, overrides: &RuntimeOverrides) {
        let ns = self.namespaces.entry(alias.into()).or_default();
        for (k, v) in overrides.iter() {
            ns.insert(k.to_owned(), v.clone());
        }
    }

    /// Looks up a dotted context path such as `["ctx", "account_id"]` or
    /// `["ctx", "user_a", "api_key"]`.
    #[must_use]
    pub fn resolve_path(&self, segments: &[String], ctx_param: &str) -> Option<&ResolvedValue> {
        match segments {
            [key] => self.values.get(key),
            [root, key] if root == ctx_param => self.values.get(key),
            [root, alias, key] if root == ctx_param => {
                self.namespaces.get(alias).and_then(|ns| ns.get(key))
            }
            _ => None,
        }
    }

    /// Clears all plain and secret entries (zeroizing secrets on drop).
    pub fn clear(&mut self) {
        self.values.clear();
        self.namespaces.clear();
    }
}

/// Errors returned while extracting values from an [`HttpResponse`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ExtractionError {
    #[error(transparent)]
    Query(#[from] QueryError),

    #[error("response body is not valid UTF-8 for {format:?} extraction: {detail}")]
    InvalidUtf8 {
        format: ExtractFormat,
        detail: String,
    },

    #[error("response body is not valid JSON: {0}")]
    InvalidJson(String),

    #[error("extraction key '{key}' could not find value at '{path}'")]
    MissingValue { key: String, path: String },

    #[error("extraction key cannot be blank")]
    BlankKey,
}

/// Validates a single [`AssertionRule`] pre-flight (JSONPath syntax, 1-based XPath syntax, and
/// `regex-lite` pattern compilation).
pub fn validate_assertion_rule(rule: &AssertionRule) -> Result<(), String> {
    match rule {
        AssertionRule::StatusCode { matcher } => match matcher {
            StatusMatcher::Range { min, max } if min > max => {
                Err(format!("status range {min}..{max} has min > max"))
            }
            StatusMatcher::OneOf(codes) if codes.is_empty() => {
                Err("status code list cannot be empty".to_owned())
            }
            _ => Ok(()),
        },
        AssertionRule::ContentType { matcher } => {
            if let StringMatcher::Matches(pat) = matcher {
                Regex::new(pat).map_err(|e| format!("invalid contentType regex '{pat}': {e}"))?;
            }
            Ok(())
        }
        AssertionRule::BodySize { matcher } => {
            if let NumericMatcher::Bounds {
                min: Some(lo),
                max: Some(hi),
            } = matcher
                && lo > hi
            {
                return Err(format!("size bounds min ({lo}) > max ({hi})"));
            }
            Ok(())
        }
        AssertionRule::DurationMs { .. } => Ok(()),
        AssertionRule::Header { name, matcher } => {
            if name.trim().is_empty() {
                return Err("header assertion name cannot be blank".to_owned());
            }
            validate_value_matcher(matcher)
        }
        AssertionRule::JsonPath { path, matcher } => {
            validate_json_path(path).map_err(|e| e.to_string())?;
            validate_value_matcher(matcher)
        }
        AssertionRule::XmlPath { path, matcher } => {
            validate_xml_path(path).map_err(|e| e.to_string())?;
            validate_value_matcher(matcher)
        }
    }
}

fn validate_value_matcher(matcher: &ValueMatcher) -> Result<(), String> {
    if let ValueMatcher::Matches(pat) = matcher {
        Regex::new(pat).map_err(|e| format!("invalid regex '{pat}': {e}"))?;
    }
    Ok(())
}

/// Validates a single [`ExtractRule`] pre-flight.
pub fn validate_extract_rule(format: ExtractFormat, rule: &ExtractRule) -> Result<(), String> {
    if rule.key.trim().is_empty() {
        return Err("extract key cannot be blank".to_owned());
    }
    match format {
        ExtractFormat::Json => validate_json_path(&rule.path).map_err(|e| e.to_string()),
        ExtractFormat::Xml => validate_xml_path(&rule.path).map_err(|e| e.to_string()),
        ExtractFormat::Header => {
            if rule.path.trim().is_empty() {
                Err("header extraction name cannot be blank".to_owned())
            } else {
                Ok(())
            }
        }
    }
}

/// Evaluates all `rules` against `response` using `env` and `ctx` (with default context parameter
/// name `"ctx"`), returning every pass/fail result with secret-tainted diffs redacted.
#[must_use]
pub fn evaluate_assertions(
    rules: &[AssertionRule],
    response: &HttpResponse,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
) -> Vec<AssertionResult> {
    evaluate_assertions_with_ctx_param(rules, response, env, ctx, "ctx")
}

/// Evaluates all `rules` against `response` using a custom `ctx_param` identifier name.
#[must_use]
pub fn evaluate_assertions_with_ctx_param(
    rules: &[AssertionRule],
    response: &HttpResponse,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
    ctx_param: &str,
) -> Vec<AssertionResult> {
    // Parse JSON / XML bodies at most once per assertion batch.
    let needs_json = rules
        .iter()
        .any(|r| matches!(r, AssertionRule::JsonPath { .. }));
    let parsed_json: Option<Result<Value, String>> = if needs_json {
        Some(
            response
                .text()
                .map_err(|e| format!("response body is not valid UTF-8: {e}"))
                .and_then(|s| {
                    serde_json::from_str::<Value>(s)
                        .map_err(|e| format!("response body is not valid JSON: {e}"))
                }),
        )
    } else {
        None
    };

    let needs_xml = rules
        .iter()
        .any(|r| matches!(r, AssertionRule::XmlPath { .. }));
    let parsed_xml: Option<Result<XmlDocument, String>> = if needs_xml {
        Some(
            response
                .text()
                .map_err(|e| format!("response body is not valid UTF-8: {e}"))
                .and_then(|s| XmlDocument::parse(s).map_err(|e| e.to_string())),
        )
    } else {
        None
    };

    rules
        .iter()
        .map(|rule| {
            eval_single_assertion(
                rule,
                response,
                env,
                ctx,
                ctx_param,
                parsed_json.as_ref(),
                parsed_xml.as_ref(),
            )
        })
        .collect()
}

/// Extracts values from `response` according to `format` and `rules` into an ephemeral
/// [`RuntimeOverrides`] map, preserving secret tainting for `rule.secret == true` and sensitive
/// response headers (`Set-Cookie`, `Authorization`, etc.).
pub fn evaluate_extractions(
    format: ExtractFormat,
    rules: &[ExtractRule],
    response: &HttpResponse,
) -> Result<RuntimeOverrides, ExtractionError> {
    let mut out = RuntimeOverrides::new();
    if rules.is_empty() {
        return Ok(out);
    }

    match format {
        ExtractFormat::Json => {
            let text = response.text().map_err(|e| ExtractionError::InvalidUtf8 {
                format,
                detail: e.to_string(),
            })?;
            let root: Value = serde_json::from_str(text)
                .map_err(|e| ExtractionError::InvalidJson(e.to_string()))?;

            for rule in rules {
                let key = rule.key.trim();
                if key.is_empty() {
                    return Err(ExtractionError::BlankKey);
                }
                let val = query_json_path(&root, &rule.path)?;
                let extracted = val
                    .and_then(|v| json_value_to_extracted_string(&v))
                    .ok_or_else(|| ExtractionError::MissingValue {
                        key: key.to_owned(),
                        path: rule.path.clone(),
                    })?;
                insert_extracted(&mut out, key, extracted, rule.secret);
            }
        }
        ExtractFormat::Xml => {
            let text = response.text().map_err(|e| ExtractionError::InvalidUtf8 {
                format,
                detail: e.to_string(),
            })?;
            let doc = XmlDocument::parse(text)?;

            for rule in rules {
                let key = rule.key.trim();
                if key.is_empty() {
                    return Err(ExtractionError::BlankKey);
                }
                let extracted = query_xml_path(&doc, &rule.path)?.ok_or_else(|| {
                    ExtractionError::MissingValue {
                        key: key.to_owned(),
                        path: rule.path.clone(),
                    }
                })?;
                insert_extracted(&mut out, key, extracted, rule.secret);
            }
        }
        ExtractFormat::Header => {
            for rule in rules {
                let key = rule.key.trim();
                if key.is_empty() {
                    return Err(ExtractionError::BlankKey);
                }
                let header_name = rule.path.trim();
                let extracted =
                    response
                        .header(header_name)
                        .map(str::to_owned)
                        .ok_or_else(|| ExtractionError::MissingValue {
                            key: key.to_owned(),
                            path: rule.path.clone(),
                        })?;
                let is_secret = rule.secret || is_sensitive_response_header(header_name);
                insert_extracted(&mut out, key, extracted, is_secret);
            }
        }
    }

    Ok(out)
}

fn insert_extracted(out: &mut RuntimeOverrides, key: &str, value: String, secret: bool) {
    if secret {
        out.insert_secret(key, Some(SecretText::new(value)));
    } else {
        out.insert_plain(key, Some(value));
    }
}

fn json_value_to_extracted_string(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(val).ok(),
    }
}

#[derive(Debug, Clone)]
enum TypedValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
    Null,
}

impl TypedValue {
    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            Self::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    fn as_display_string(&self) -> String {
        match self {
            Self::String(s) => s.clone(),
            Self::Integer(i) => i.to_string(),
            Self::Float(f) => f.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::Null => "null".to_owned(),
        }
    }
}

struct EvaluatedExpr {
    value: TypedValue,
    sensitive: bool,
}

impl EvaluatedExpr {
    fn display_for_diff(&self) -> String {
        if self.sensitive {
            "[REDACTED]".to_owned()
        } else {
            self.value.as_display_string()
        }
    }
}

impl Drop for EvaluatedExpr {
    fn drop(&mut self) {
        if self.sensitive
            && let TypedValue::String(s) = &mut self.value
        {
            s.zeroize();
        }
    }
}

fn eval_expr(
    expr: &TestExpr,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
    ctx_param: &str,
) -> Result<EvaluatedExpr, String> {
    match expr {
        TestExpr::String(raw) => {
            if !raw.contains("{{") {
                return Ok(EvaluatedExpr {
                    value: TypedValue::String(raw.clone()),
                    sensitive: false,
                });
            }
            let mut issues = Vec::new();
            let expanded = expand_template(raw, "assertion", env, &mut issues);
            if !issues.is_empty() {
                return Err(format!(
                    "unresolved template in assertion expression: '{raw}'"
                ));
            }
            Ok(EvaluatedExpr {
                value: TypedValue::String(expanded.value.clone()),
                sensitive: expanded.contains_secret,
            })
        }
        TestExpr::Integer(i) => Ok(EvaluatedExpr {
            value: TypedValue::Integer(*i),
            sensitive: false,
        }),
        TestExpr::Number(raw) => {
            let parsed = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite())
                .ok_or_else(|| format!("invalid numeric literal '{raw}'"))?;
            Ok(EvaluatedExpr {
                value: TypedValue::Float(parsed),
                sensitive: false,
            })
        }
        TestExpr::Bool(b) => Ok(EvaluatedExpr {
            value: TypedValue::Bool(*b),
            sensitive: false,
        }),
        TestExpr::Null => Ok(EvaluatedExpr {
            value: TypedValue::Null,
            sensitive: false,
        }),
        TestExpr::CtxPath(segments) => {
            let Some(val) = ctx.resolve_path(segments, ctx_param) else {
                return Err(format!("context path '{}' is not set", segments.join(".")));
            };
            let sensitive = val.is_secret();
            match val.as_str() {
                Some(s) => Ok(EvaluatedExpr {
                    value: TypedValue::String(s.to_owned()),
                    sensitive,
                }),
                None => Ok(EvaluatedExpr {
                    value: TypedValue::Null,
                    sensitive,
                }),
            }
        }
    }
}

fn eval_single_assertion(
    rule: &AssertionRule,
    response: &HttpResponse,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
    ctx_param: &str,
    parsed_json: Option<&Result<Value, String>>,
    parsed_xml: Option<&Result<XmlDocument, String>>,
) -> AssertionResult {
    match rule {
        AssertionRule::StatusCode { matcher } => eval_status_code(response.status, matcher),
        AssertionRule::ContentType { matcher } => eval_content_type(
            response.header("content-type"),
            matcher,
            env,
            ctx,
            ctx_param,
        ),
        AssertionRule::BodySize { matcher } => eval_body_size(response.body.len(), matcher),
        AssertionRule::DurationMs { matcher } => {
            let elapsed_ms = u64::try_from(response.elapsed().as_millis()).unwrap_or(u64::MAX);
            eval_duration_ms(elapsed_ms, matcher)
        }
        AssertionRule::Header { name, matcher } => {
            let header_name = name.trim();
            let label = format!("header {header_name}");
            let sensitive_actual = is_sensitive_response_header(header_name);
            let actual = response
                .header(header_name)
                .map(|v| TypedValue::String(v.to_owned()));
            eval_value_matcher(
                &label,
                actual.as_ref(),
                sensitive_actual,
                matcher,
                env,
                ctx,
                ctx_param,
            )
        }
        AssertionRule::JsonPath { path, matcher } => {
            let label = format!("json {path}");
            let root = match parsed_json {
                Some(Ok(v)) => v,
                Some(Err(err)) => {
                    return AssertionResult {
                        label,
                        passed: false,
                        expected: format_value_matcher_short(matcher),
                        actual: "<invalid json>".to_owned(),
                        message: Some(err.clone()),
                    };
                }
                None => unreachable!("parsed_json populated when JsonPath rules exist"),
            };
            match query_json_path(root, path) {
                Ok(found) => {
                    let actual = found.as_ref().map(json_to_typed_value);
                    eval_value_matcher(&label, actual.as_ref(), false, matcher, env, ctx, ctx_param)
                }
                Err(err) => AssertionResult {
                    label,
                    passed: false,
                    expected: format_value_matcher_short(matcher),
                    actual: "<query error>".to_owned(),
                    message: Some(err.to_string()),
                },
            }
        }
        AssertionRule::XmlPath { path, matcher } => {
            let label = format!("xml {path}");
            let doc = match parsed_xml {
                Some(Ok(d)) => d,
                Some(Err(err)) => {
                    return AssertionResult {
                        label,
                        passed: false,
                        expected: format_value_matcher_short(matcher),
                        actual: "<invalid xml>".to_owned(),
                        message: Some(err.clone()),
                    };
                }
                None => unreachable!("parsed_xml populated when XmlPath rules exist"),
            };
            match query_xml_path(doc, path) {
                Ok(found) => {
                    let actual = found.map(TypedValue::String);
                    eval_value_matcher(&label, actual.as_ref(), false, matcher, env, ctx, ctx_param)
                }
                Err(err) => AssertionResult {
                    label,
                    passed: false,
                    expected: format_value_matcher_short(matcher),
                    actual: "<query error>".to_owned(),
                    message: Some(err.to_string()),
                },
            }
        }
    }
}

fn eval_status_code(actual: u16, matcher: &StatusMatcher) -> AssertionResult {
    let (passed, expected) = match matcher {
        StatusMatcher::Exact(code) => (actual == *code, code.to_string()),
        StatusMatcher::Range { min, max } => {
            (actual >= *min && actual <= *max, format!("{min}..{max}"))
        }
        StatusMatcher::OneOf(codes) => (
            codes.contains(&actual),
            format!(
                "[{}]",
                codes
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    };
    AssertionResult {
        label: "code".to_owned(),
        passed,
        expected,
        actual: actual.to_string(),
        message: (!passed).then(|| format!("expected HTTP status {matcher:?}, got {actual}")),
    }
}

fn eval_content_type(
    actual_opt: Option<&str>,
    matcher: &StringMatcher,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
    ctx_param: &str,
) -> AssertionResult {
    let actual_raw = actual_opt.unwrap_or("<missing>");
    match matcher {
        StringMatcher::Matches(pat) => match Regex::new(pat) {
            Ok(re) => {
                let passed = actual_opt.is_some_and(|v| re.is_match(v));
                AssertionResult {
                    label: "contentType".to_owned(),
                    passed,
                    expected: format!("matches /{pat}/"),
                    actual: actual_raw.to_owned(),
                    message: (!passed)
                        .then(|| format!("Content-Type '{actual_raw}' did not match /{pat}/")),
                }
            }
            Err(err) => AssertionResult {
                label: "contentType".to_owned(),
                passed: false,
                expected: format!("matches /{pat}/"),
                actual: actual_raw.to_owned(),
                message: Some(format!("invalid regex: {err}")),
            },
        },
        StringMatcher::Equals(expr)
        | StringMatcher::Contains(expr)
        | StringMatcher::StartsWith(expr)
        | StringMatcher::EndsWith(expr) => {
            let evaluated = match eval_expr(expr, env, ctx, ctx_param) {
                Ok(v) => v,
                Err(err) => {
                    return AssertionResult {
                        label: "contentType".to_owned(),
                        passed: false,
                        expected: "<expression error>".to_owned(),
                        actual: actual_raw.to_owned(),
                        message: Some(err),
                    };
                }
            };
            let target = evaluated.value.as_display_string().to_ascii_lowercase();
            let actual_lower = actual_opt.map(str::to_ascii_lowercase);
            let media_lower = actual_opt
                .and_then(|v| v.split(';').next())
                .map(|m| m.trim().to_ascii_lowercase());

            let (passed, op) = match matcher {
                StringMatcher::Equals(_) => (
                    actual_lower.as_deref() == Some(target.as_str())
                        || media_lower.as_deref() == Some(target.as_str()),
                    "==",
                ),
                StringMatcher::Contains(_) => (
                    actual_lower.as_deref().is_some_and(|a| a.contains(&target)),
                    "contains",
                ),
                StringMatcher::StartsWith(_) => (
                    actual_lower
                        .as_deref()
                        .is_some_and(|a| a.starts_with(&target)),
                    "startsWith",
                ),
                StringMatcher::EndsWith(_) => (
                    actual_lower
                        .as_deref()
                        .is_some_and(|a| a.ends_with(&target)),
                    "endsWith",
                ),
                StringMatcher::Matches(_) => unreachable!(),
            };
            let expected_disp = format!("{op} {}", evaluated.display_for_diff());
            let actual_disp = if evaluated.sensitive {
                "[REDACTED]".to_owned()
            } else {
                actual_raw.to_owned()
            };
            AssertionResult {
                label: "contentType".to_owned(),
                passed,
                expected: expected_disp.clone(),
                actual: actual_disp.clone(),
                message: (!passed)
                    .then(|| format!("expected Content-Type {expected_disp}, got {actual_disp}")),
            }
        }
    }
}

fn eval_body_size(actual_len: usize, matcher: &NumericMatcher) -> AssertionResult {
    let actual = i64::try_from(actual_len).unwrap_or(i64::MAX);
    let (passed, expected) = match matcher {
        NumericMatcher::Equals(n) => (actual == *n, format!("== {n} B")),
        NumericMatcher::NotEquals(n) => (actual != *n, format!("!= {n} B")),
        NumericMatcher::LessThan(n) => (actual < *n, format!("< {n} B")),
        NumericMatcher::LessOrEqual(n) => (actual <= *n, format!("<= {n} B")),
        NumericMatcher::GreaterThan(n) => (actual > *n, format!("> {n} B")),
        NumericMatcher::GreaterOrEqual(n) => (actual >= *n, format!(">= {n} B")),
        NumericMatcher::Bounds { min, max } => {
            let min_ok = min.is_none_or(|lo| actual >= lo);
            let max_ok = max.is_none_or(|hi| actual <= hi);
            let desc = match (min, max) {
                (Some(lo), Some(hi)) => format!("{lo}..={hi} B"),
                (Some(lo), None) => format!(">= {lo} B"),
                (None, Some(hi)) => format!("<= {hi} B"),
                (None, None) => "any size".to_owned(),
            };
            (min_ok && max_ok, desc)
        }
    };
    AssertionResult {
        label: "size".to_owned(),
        passed,
        expected: expected.clone(),
        actual: format!("{actual} B"),
        message: (!passed).then(|| format!("expected body size {expected}, got {actual} B")),
    }
}

fn eval_duration_ms(actual_ms: u64, matcher: &DurationMatcher) -> AssertionResult {
    let (passed, expected) = match matcher {
        DurationMatcher::LessThanMs(ms) => (actual_ms < *ms, format!("< {ms} ms")),
        DurationMatcher::LessOrEqualMs(ms) => (actual_ms <= *ms, format!("<= {ms} ms")),
        DurationMatcher::GreaterThanMs(ms) => (actual_ms > *ms, format!("> {ms} ms")),
        DurationMatcher::GreaterOrEqualMs(ms) => (actual_ms >= *ms, format!(">= {ms} ms")),
    };
    AssertionResult {
        label: "duration".to_owned(),
        passed,
        expected: expected.clone(),
        actual: format!("{actual_ms} ms"),
        message: (!passed).then(|| format!("expected duration {expected}, got {actual_ms} ms")),
    }
}

fn eval_value_matcher(
    label: &str,
    actual: Option<&TypedValue>,
    sensitive_actual: bool,
    matcher: &ValueMatcher,
    env: &ResolvedEnvironment,
    ctx: &TestContext,
    ctx_param: &str,
) -> AssertionResult {
    let format_actual = |redact: bool| -> String {
        match actual {
            None => "<missing>".to_owned(),
            Some(_) if redact => "[REDACTED]".to_owned(),
            Some(v) => v.as_display_string(),
        }
    };

    match matcher {
        ValueMatcher::Exists => {
            let passed = actual.is_some();
            AssertionResult {
                label: label.to_owned(),
                passed,
                expected: "exists".to_owned(),
                actual: format_actual(sensitive_actual),
                message: (!passed).then(|| format!("{label} did not exist")),
            }
        }
        ValueMatcher::NotExists => {
            let passed = actual.is_none();
            AssertionResult {
                label: label.to_owned(),
                passed,
                expected: "notExists".to_owned(),
                actual: format_actual(sensitive_actual),
                message: (!passed).then(|| format!("expected {label} to be absent")),
            }
        }
        ValueMatcher::IsNull => {
            let passed = matches!(actual, Some(TypedValue::Null));
            AssertionResult {
                label: label.to_owned(),
                passed,
                expected: "null".to_owned(),
                actual: format_actual(sensitive_actual),
                message: (!passed).then(|| format!("expected {label} to be null")),
            }
        }
        ValueMatcher::NotNull => {
            let passed = actual.is_some() && !matches!(actual, Some(TypedValue::Null));
            AssertionResult {
                label: label.to_owned(),
                passed,
                expected: "notNull".to_owned(),
                actual: format_actual(sensitive_actual),
                message: (!passed).then(|| format!("expected {label} to be non-null")),
            }
        }
        ValueMatcher::Matches(pat) => match Regex::new(pat) {
            Ok(re) => {
                let passed = actual.is_some_and(|v| re.is_match(&v.as_display_string()));
                let actual_disp = format_actual(sensitive_actual);
                AssertionResult {
                    label: label.to_owned(),
                    passed,
                    expected: format!("matches /{pat}/"),
                    actual: actual_disp.clone(),
                    message: (!passed)
                        .then(|| format!("{label} ({actual_disp}) did not match /{pat}/")),
                }
            }
            Err(err) => AssertionResult {
                label: label.to_owned(),
                passed: false,
                expected: format!("matches /{pat}/"),
                actual: format_actual(sensitive_actual),
                message: Some(format!("invalid regex: {err}")),
            },
        },
        ValueMatcher::Equals(expr)
        | ValueMatcher::NotEquals(expr)
        | ValueMatcher::LessThan(expr)
        | ValueMatcher::LessOrEqual(expr)
        | ValueMatcher::GreaterThan(expr)
        | ValueMatcher::GreaterOrEqual(expr)
        | ValueMatcher::Contains(expr)
        | ValueMatcher::StartsWith(expr)
        | ValueMatcher::EndsWith(expr) => {
            let evaluated = match eval_expr(expr, env, ctx, ctx_param) {
                Ok(v) => v,
                Err(err) => {
                    return AssertionResult {
                        label: label.to_owned(),
                        passed: false,
                        expected: "<expression error>".to_owned(),
                        actual: format_actual(sensitive_actual),
                        message: Some(err),
                    };
                }
            };
            let redact = sensitive_actual || evaluated.sensitive;
            let actual_disp = format_actual(redact);
            let exp_disp = evaluated.display_for_diff();

            let (passed, op) = match matcher {
                ValueMatcher::Equals(_) => (
                    actual.is_some_and(|a| typed_values_equal(a, &evaluated.value)),
                    "==",
                ),
                ValueMatcher::NotEquals(_) => (
                    actual.is_some_and(|a| !typed_values_equal(a, &evaluated.value)),
                    "!=",
                ),
                ValueMatcher::LessThan(_) => {
                    (compare_numeric(actual, &evaluated.value, |a, b| a < b), "<")
                }
                ValueMatcher::LessOrEqual(_) => (
                    compare_numeric(actual, &evaluated.value, |a, b| a <= b),
                    "<=",
                ),
                ValueMatcher::GreaterThan(_) => {
                    (compare_numeric(actual, &evaluated.value, |a, b| a > b), ">")
                }
                ValueMatcher::GreaterOrEqual(_) => (
                    compare_numeric(actual, &evaluated.value, |a, b| a >= b),
                    ">=",
                ),
                ValueMatcher::Contains(_) => (
                    actual.is_some_and(|a| {
                        a.as_display_string()
                            .contains(&evaluated.value.as_display_string())
                    }),
                    "contains",
                ),
                ValueMatcher::StartsWith(_) => (
                    actual.is_some_and(|a| {
                        a.as_display_string()
                            .starts_with(&evaluated.value.as_display_string())
                    }),
                    "startsWith",
                ),
                ValueMatcher::EndsWith(_) => (
                    actual.is_some_and(|a| {
                        a.as_display_string()
                            .ends_with(&evaluated.value.as_display_string())
                    }),
                    "endsWith",
                ),
                _ => unreachable!(),
            };

            let expected = format!("{op} {exp_disp}");
            AssertionResult {
                label: label.to_owned(),
                passed,
                expected: expected.clone(),
                actual: actual_disp.clone(),
                message: (!passed)
                    .then(|| format!("expected {label} {expected}, got {actual_disp}")),
            }
        }
    }
}

fn json_to_typed_value(v: &Value) -> TypedValue {
    match v {
        Value::Null => TypedValue::Null,
        Value::Bool(b) => TypedValue::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                TypedValue::Integer(i)
            } else if let Some(f) = n.as_f64() {
                TypedValue::Float(f)
            } else {
                TypedValue::String(n.to_string())
            }
        }
        Value::String(s) => TypedValue::String(s.clone()),
        Value::Array(_) | Value::Object(_) => {
            TypedValue::String(serde_json::to_string(v).unwrap_or_default())
        }
    }
}

fn typed_values_equal(actual: &TypedValue, expected: &TypedValue) -> bool {
    match (actual, expected) {
        (TypedValue::Null, TypedValue::Null) => true,
        (TypedValue::Bool(a), TypedValue::Bool(b)) => a == b,
        (TypedValue::Integer(a), TypedValue::Integer(b)) => a == b,
        (TypedValue::Integer(a), TypedValue::Float(b)) => (*a as f64 - *b).abs() < f64::EPSILON,
        (TypedValue::Float(a), TypedValue::Integer(b)) => (*a - *b as f64).abs() < f64::EPSILON,
        (TypedValue::Float(a), TypedValue::Float(b)) => (*a - *b).abs() < f64::EPSILON,
        (TypedValue::String(a), TypedValue::String(b)) => a == b,
        // Allow XML/Header string values or ctx string extractions to match integer/bool/float literals.
        (TypedValue::String(s), TypedValue::Integer(i)) => s.trim().parse::<i64>().ok() == Some(*i),
        (TypedValue::Integer(i), TypedValue::String(s)) => s.trim().parse::<i64>().ok() == Some(*i),
        (TypedValue::String(s), TypedValue::Float(f)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .is_some_and(|v| (v - *f).abs() < f64::EPSILON),
        (TypedValue::Float(f), TypedValue::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .is_some_and(|v| (v - *f).abs() < f64::EPSILON),
        (TypedValue::String(s), TypedValue::Bool(b)) => {
            s.trim().eq_ignore_ascii_case(&b.to_string())
        }
        (TypedValue::Bool(b), TypedValue::String(s)) => {
            s.trim().eq_ignore_ascii_case(&b.to_string())
        }
        _ => false,
    }
}

fn compare_numeric(
    actual: Option<&TypedValue>,
    expected: &TypedValue,
    cmp: impl FnOnce(f64, f64) -> bool,
) -> bool {
    match (actual.and_then(TypedValue::as_f64), expected.as_f64()) {
        (Some(a), Some(b)) => cmp(a, b),
        _ => false,
    }
}

fn format_value_matcher_short(matcher: &ValueMatcher) -> String {
    match matcher {
        ValueMatcher::Exists => "exists".to_owned(),
        ValueMatcher::NotExists => "notExists".to_owned(),
        ValueMatcher::IsNull => "null".to_owned(),
        ValueMatcher::NotNull => "notNull".to_owned(),
        ValueMatcher::Matches(pat) => format!("matches /{pat}/"),
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::ResponseTimings;
    use std::time::Duration;

    fn sample_response(status: u16, headers: Vec<(&str, &str)>, body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            protocol: Some("HTTP/2".to_owned()),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            body: body.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings {
                total: Duration::from_millis(120),
                ..ResponseTimings::default()
            },
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    #[test]
    fn test_context_merges_top_level_and_aliased_secrets_without_debug_leaks() {
        // Arrange
        let mut ctx = TestContext::new();
        let mut overrides = RuntimeOverrides::new();
        overrides.insert_plain("id", Some("acc-1".to_owned()));
        overrides.insert_secret("token", Some(SecretText::new("super-secret-ctx")));

        // Act
        ctx.merge(&overrides);
        ctx.merge_aliased("user_a", &overrides);
        let debug_str = format!("{ctx:?}");

        // Assert
        assert_eq!(
            ctx.resolve_path(&["ctx".to_owned(), "id".to_owned()], "ctx")
                .and_then(ResolvedValue::as_str),
            Some("acc-1")
        );
        assert_eq!(
            ctx.resolve_path(
                &["ctx".to_owned(), "user_a".to_owned(), "token".to_owned()],
                "ctx"
            )
            .and_then(ResolvedValue::as_str),
            Some("super-secret-ctx")
        );
        assert!(!debug_str.contains("super-secret-ctx"));
    }

    #[test]
    fn validate_assertion_rule_rejects_bad_regex_and_zero_based_xpath() {
        // Arrange
        let bad_regex = AssertionRule::ContentType {
            matcher: StringMatcher::Matches("[unclosed".to_owned()),
        };
        let bad_xpath = AssertionRule::XmlPath {
            path: "/order/item[0]".to_owned(),
            matcher: ValueMatcher::Exists,
        };

        // Act & Assert
        assert!(validate_assertion_rule(&bad_regex).is_err());
        assert!(validate_assertion_rule(&bad_xpath).is_err());
    }

    #[test]
    fn evaluate_assertions_redacts_set_cookie_and_secret_ctx_failures() {
        // Arrange
        let resp = sample_response(
            200,
            vec![
                ("content-type", "application/json"),
                ("set-cookie", "sid=live-cookie-secret; HttpOnly"),
            ],
            br#"{"token":"wrong-server-secret"}"#,
        );
        let env = ResolvedEnvironment::default();
        let mut ctx = TestContext::new();
        ctx.insert_secret("expected_tok", Some(SecretText::new("expected-secret-val")));

        let rules = vec![
            AssertionRule::Header {
                name: "Set-Cookie".to_owned(),
                matcher: ValueMatcher::Contains(TestExpr::String("other".to_owned())),
            },
            AssertionRule::JsonPath {
                path: "$.token".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::CtxPath(vec![
                    "ctx".to_owned(),
                    "expected_tok".to_owned(),
                ])),
            },
        ];

        // Act
        let results = evaluate_assertions(&rules, &resp, &env, &ctx);
        let serialized = serde_json::to_string(&results).expect("serialize results");

        // Assert
        assert_eq!(results.len(), 2);
        assert!(!results[0].passed);
        assert!(!results[1].passed);
        assert!(!serialized.contains("live-cookie-secret"));
        assert!(!serialized.contains("expected-secret-val"));
        assert!(!serialized.contains("wrong-server-secret"));
        assert!(results[0].actual == "[REDACTED]");
        assert!(results[1].expected.contains("[REDACTED]"));
        assert!(results[1].actual == "[REDACTED]");
    }
}

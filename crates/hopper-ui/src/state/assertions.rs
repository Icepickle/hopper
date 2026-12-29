//! Editable UI draft rows for inline request [`AssertionRule`]s with pre-flight validation.

use hopper_core::{
    AssertionRule, DurationMatcher, NumericMatcher, StatusMatcher, StringMatcher, TestExpr,
    ValueMatcher, validate_assertion_rule,
};

/// Assertion rule category selectable in the Request editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionKindDraft {
    StatusCode,
    ContentType,
    BodySize,
    DurationMs,
    Header,
    JsonPath,
    XmlPath,
}

impl AssertionKindDraft {
    pub const ALL: &'static [Self] = &[
        Self::StatusCode,
        Self::ContentType,
        Self::BodySize,
        Self::DurationMs,
        Self::Header,
        Self::JsonPath,
        Self::XmlPath,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StatusCode => "Status Code",
            Self::ContentType => "Content-Type",
            Self::BodySize => "Body Size (B)",
            Self::DurationMs => "Duration (ms)",
            Self::Header => "Header",
            Self::JsonPath => "JSONPath",
            Self::XmlPath => "XPath (1-based)",
        }
    }

    #[must_use]
    pub const fn uses_target(self) -> bool {
        matches!(self, Self::Header | Self::JsonPath | Self::XmlPath)
    }

    #[must_use]
    pub const fn target_hint(self) -> &'static str {
        match self {
            Self::Header => "X-Request-Id",
            Self::JsonPath => "$.status",
            Self::XmlPath => "/order/item[1]/@sku",
            _ => "",
        }
    }

    #[must_use]
    pub const fn available_ops(self) -> &'static [AssertionOpDraft] {
        match self {
            Self::StatusCode => &[
                AssertionOpDraft::Equals,
                AssertionOpDraft::Range,
                AssertionOpDraft::OneOf,
            ],
            Self::ContentType => &[
                AssertionOpDraft::Contains,
                AssertionOpDraft::Equals,
                AssertionOpDraft::StartsWith,
                AssertionOpDraft::EndsWith,
                AssertionOpDraft::Matches,
            ],
            Self::BodySize => &[
                AssertionOpDraft::GreaterThan,
                AssertionOpDraft::GreaterOrEqual,
                AssertionOpDraft::LessThan,
                AssertionOpDraft::LessOrEqual,
                AssertionOpDraft::Equals,
                AssertionOpDraft::NotEquals,
                AssertionOpDraft::Bounds,
            ],
            Self::DurationMs => &[
                AssertionOpDraft::LessThan,
                AssertionOpDraft::LessOrEqual,
                AssertionOpDraft::GreaterThan,
                AssertionOpDraft::GreaterOrEqual,
            ],
            Self::Header | Self::JsonPath | Self::XmlPath => &[
                AssertionOpDraft::Equals,
                AssertionOpDraft::NotEquals,
                AssertionOpDraft::Exists,
                AssertionOpDraft::NotExists,
                AssertionOpDraft::Contains,
                AssertionOpDraft::StartsWith,
                AssertionOpDraft::EndsWith,
                AssertionOpDraft::Matches,
                AssertionOpDraft::GreaterThan,
                AssertionOpDraft::GreaterOrEqual,
                AssertionOpDraft::LessThan,
                AssertionOpDraft::LessOrEqual,
                AssertionOpDraft::IsNull,
                AssertionOpDraft::NotNull,
            ],
        }
    }

    #[must_use]
    pub const fn default_op(self) -> AssertionOpDraft {
        self.available_ops()[0]
    }
}

/// Assertion comparison operator selectable in the Request editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertionOpDraft {
    Equals,
    NotEquals,
    Range,
    OneOf,
    Bounds,
    Exists,
    NotExists,
    IsNull,
    NotNull,
    Contains,
    StartsWith,
    EndsWith,
    Matches,
    LessThan,
    LessOrEqual,
    GreaterThan,
    GreaterOrEqual,
}

impl AssertionOpDraft {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Equals => "==",
            Self::NotEquals => "!=",
            Self::Range => "range (a..b)",
            Self::OneOf => "one of (a, b)",
            Self::Bounds => "bounds (min..max)",
            Self::Exists => "exists",
            Self::NotExists => "notExists",
            Self::IsNull => "null",
            Self::NotNull => "notNull",
            Self::Contains => "contains",
            Self::StartsWith => "startsWith",
            Self::EndsWith => "endsWith",
            Self::Matches => "matches (regex)",
            Self::LessThan => "<",
            Self::LessOrEqual => "<=",
            Self::GreaterThan => ">",
            Self::GreaterOrEqual => ">=",
        }
    }

    #[must_use]
    pub const fn uses_expected(self) -> bool {
        !matches!(
            self,
            Self::Exists | Self::NotExists | Self::IsNull | Self::NotNull
        )
    }
}

/// Editable assertion row inside [`crate::state::RequestDraft`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionRowDraft {
    pub kind: AssertionKindDraft,
    pub target: String,
    pub op: AssertionOpDraft,
    pub expected: String,
}

impl AssertionRowDraft {
    /// Creates a convenient default `Status Code == 200` assertion row.
    #[must_use]
    pub fn default_status_200() -> Self {
        Self {
            kind: AssertionKindDraft::StatusCode,
            target: String::new(),
            op: AssertionOpDraft::Equals,
            expected: "200".to_owned(),
        }
    }

    /// Returns context-sensitive hint text for the expected value input.
    #[must_use]
    pub const fn expected_hint(&self) -> &'static str {
        match (self.kind, self.op) {
            (AssertionKindDraft::StatusCode, AssertionOpDraft::Range) => "200..299",
            (AssertionKindDraft::StatusCode, AssertionOpDraft::OneOf) => "200, 201, 204",
            (AssertionKindDraft::StatusCode, _) => "200",
            (AssertionKindDraft::ContentType, AssertionOpDraft::Matches) => "json|xml",
            (AssertionKindDraft::ContentType, _) => "json",
            (AssertionKindDraft::BodySize, AssertionOpDraft::Bounds) => "10..65536",
            (AssertionKindDraft::BodySize, _) => "0",
            (AssertionKindDraft::DurationMs, _) => "500",
            (_, AssertionOpDraft::Matches) => "^req-[0-9]+$",
            _ => "value or {{var}}",
        }
    }

    /// Converts a persisted [`AssertionRule`] into an editable [`AssertionRowDraft`].
    #[must_use]
    pub fn from_rule(rule: &AssertionRule) -> Self {
        match rule {
            AssertionRule::StatusCode { matcher } => {
                let (op, expected) = match matcher {
                    StatusMatcher::Exact(code) => (AssertionOpDraft::Equals, code.to_string()),
                    StatusMatcher::Range { min, max } => {
                        (AssertionOpDraft::Range, format!("{min}..{max}"))
                    }
                    StatusMatcher::OneOf(codes) => (
                        AssertionOpDraft::OneOf,
                        codes
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                };
                Self {
                    kind: AssertionKindDraft::StatusCode,
                    target: String::new(),
                    op,
                    expected,
                }
            }
            AssertionRule::ContentType { matcher } => {
                let (op, expected) = match matcher {
                    StringMatcher::Equals(e) => (AssertionOpDraft::Equals, format_expr(e)),
                    StringMatcher::Contains(e) => (AssertionOpDraft::Contains, format_expr(e)),
                    StringMatcher::StartsWith(e) => (AssertionOpDraft::StartsWith, format_expr(e)),
                    StringMatcher::EndsWith(e) => (AssertionOpDraft::EndsWith, format_expr(e)),
                    StringMatcher::Matches(pat) => (AssertionOpDraft::Matches, pat.clone()),
                };
                Self {
                    kind: AssertionKindDraft::ContentType,
                    target: String::new(),
                    op,
                    expected,
                }
            }
            AssertionRule::BodySize { matcher } => {
                let (op, expected) = match matcher {
                    NumericMatcher::Equals(n) => (AssertionOpDraft::Equals, n.to_string()),
                    NumericMatcher::NotEquals(n) => (AssertionOpDraft::NotEquals, n.to_string()),
                    NumericMatcher::LessThan(n) => (AssertionOpDraft::LessThan, n.to_string()),
                    NumericMatcher::LessOrEqual(n) => {
                        (AssertionOpDraft::LessOrEqual, n.to_string())
                    }
                    NumericMatcher::GreaterThan(n) => {
                        (AssertionOpDraft::GreaterThan, n.to_string())
                    }
                    NumericMatcher::GreaterOrEqual(n) => {
                        (AssertionOpDraft::GreaterOrEqual, n.to_string())
                    }
                    NumericMatcher::Bounds { min, max } => (
                        AssertionOpDraft::Bounds,
                        format!(
                            "{}..{}",
                            min.map(|v| v.to_string()).unwrap_or_default(),
                            max.map(|v| v.to_string()).unwrap_or_default()
                        ),
                    ),
                };
                Self {
                    kind: AssertionKindDraft::BodySize,
                    target: String::new(),
                    op,
                    expected,
                }
            }
            AssertionRule::DurationMs { matcher } => {
                let (op, expected) = match matcher {
                    DurationMatcher::LessThanMs(ms) => (AssertionOpDraft::LessThan, ms.to_string()),
                    DurationMatcher::LessOrEqualMs(ms) => {
                        (AssertionOpDraft::LessOrEqual, ms.to_string())
                    }
                    DurationMatcher::GreaterThanMs(ms) => {
                        (AssertionOpDraft::GreaterThan, ms.to_string())
                    }
                    DurationMatcher::GreaterOrEqualMs(ms) => {
                        (AssertionOpDraft::GreaterOrEqual, ms.to_string())
                    }
                };
                Self {
                    kind: AssertionKindDraft::DurationMs,
                    target: String::new(),
                    op,
                    expected,
                }
            }
            AssertionRule::Header { name, matcher } => {
                let (op, expected) = decompose_value_matcher(matcher);
                Self {
                    kind: AssertionKindDraft::Header,
                    target: name.clone(),
                    op,
                    expected,
                }
            }
            AssertionRule::JsonPath { path, matcher } => {
                let (op, expected) = decompose_value_matcher(matcher);
                Self {
                    kind: AssertionKindDraft::JsonPath,
                    target: path.clone(),
                    op,
                    expected,
                }
            }
            AssertionRule::XmlPath { path, matcher } => {
                let (op, expected) = decompose_value_matcher(matcher);
                Self {
                    kind: AssertionKindDraft::XmlPath,
                    target: path.clone(),
                    op,
                    expected,
                }
            }
        }
    }

    /// Parses and validates this draft row into a canonical [`AssertionRule`].
    pub fn to_rule(&self) -> Result<AssertionRule, String> {
        let rule = match self.kind {
            AssertionKindDraft::StatusCode => {
                let matcher = match self.op {
                    AssertionOpDraft::Equals => {
                        let code =
                            self.expected.trim().parse::<u16>().map_err(|_| {
                                "Status code must be an integer (e.g., 200)".to_owned()
                            })?;
                        StatusMatcher::Exact(code)
                    }
                    AssertionOpDraft::Range => {
                        let (lo_s, hi_s) =
                            self.expected.trim().split_once("..").ok_or_else(|| {
                                "Status range must use 'min..max' (e.g., 200..299)".to_owned()
                            })?;
                        let min = lo_s
                            .trim()
                            .parse::<u16>()
                            .map_err(|_| "Invalid minimum status code".to_owned())?;
                        let max = hi_s
                            .trim()
                            .parse::<u16>()
                            .map_err(|_| "Invalid maximum status code".to_owned())?;
                        StatusMatcher::Range { min, max }
                    }
                    AssertionOpDraft::OneOf => {
                        let mut codes = Vec::new();
                        for part in self.expected.split(',') {
                            let p = part.trim();
                            if p.is_empty() {
                                continue;
                            }
                            let c = p.parse::<u16>().map_err(|_| {
                                format!("Invalid status code '{p}' in comma-separated list")
                            })?;
                            codes.push(c);
                        }
                        StatusMatcher::OneOf(codes)
                    }
                    _ => return Err("Unsupported operator for Status Code".to_owned()),
                };
                AssertionRule::StatusCode { matcher }
            }
            AssertionKindDraft::ContentType => {
                let raw = self.expected.trim().to_owned();
                if raw.is_empty() {
                    return Err("Content-Type expected value cannot be empty".to_owned());
                }
                let matcher = match self.op {
                    AssertionOpDraft::Equals => StringMatcher::Equals(TestExpr::String(raw)),
                    AssertionOpDraft::Contains => StringMatcher::Contains(TestExpr::String(raw)),
                    AssertionOpDraft::StartsWith => {
                        StringMatcher::StartsWith(TestExpr::String(raw))
                    }
                    AssertionOpDraft::EndsWith => StringMatcher::EndsWith(TestExpr::String(raw)),
                    AssertionOpDraft::Matches => StringMatcher::Matches(raw),
                    _ => return Err("Unsupported operator for Content-Type".to_owned()),
                };
                AssertionRule::ContentType { matcher }
            }
            AssertionKindDraft::BodySize => {
                let matcher = match self.op {
                    AssertionOpDraft::Bounds => {
                        let (lo_s, hi_s) =
                            self.expected.trim().split_once("..").ok_or_else(|| {
                                "Size bounds must use 'min..max' (e.g., 10..65536)".to_owned()
                            })?;
                        let min = if lo_s.trim().is_empty() {
                            None
                        } else {
                            Some(
                                lo_s.trim()
                                    .parse::<i64>()
                                    .map_err(|_| "Invalid min byte size".to_owned())?,
                            )
                        };
                        let max = if hi_s.trim().is_empty() {
                            None
                        } else {
                            Some(
                                hi_s.trim()
                                    .parse::<i64>()
                                    .map_err(|_| "Invalid max byte size".to_owned())?,
                            )
                        };
                        if min.is_none() && max.is_none() {
                            return Err("Specify at least min or max byte size".to_owned());
                        }
                        NumericMatcher::Bounds { min, max }
                    }
                    op => {
                        let bytes =
                            self.expected.trim().parse::<i64>().map_err(|_| {
                                "Body size must be an integer byte count".to_owned()
                            })?;
                        match op {
                            AssertionOpDraft::Equals => NumericMatcher::Equals(bytes),
                            AssertionOpDraft::NotEquals => NumericMatcher::NotEquals(bytes),
                            AssertionOpDraft::LessThan => NumericMatcher::LessThan(bytes),
                            AssertionOpDraft::LessOrEqual => NumericMatcher::LessOrEqual(bytes),
                            AssertionOpDraft::GreaterThan => NumericMatcher::GreaterThan(bytes),
                            AssertionOpDraft::GreaterOrEqual => {
                                NumericMatcher::GreaterOrEqual(bytes)
                            }
                            _ => return Err("Unsupported operator for Body Size".to_owned()),
                        }
                    }
                };
                AssertionRule::BodySize { matcher }
            }
            AssertionKindDraft::DurationMs => {
                let ms = self
                    .expected
                    .trim()
                    .trim_end_matches("ms")
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "Duration must be an integer millisecond value".to_owned())?;
                let matcher = match self.op {
                    AssertionOpDraft::LessThan => DurationMatcher::LessThanMs(ms),
                    AssertionOpDraft::LessOrEqual => DurationMatcher::LessOrEqualMs(ms),
                    AssertionOpDraft::GreaterThan => DurationMatcher::GreaterThanMs(ms),
                    AssertionOpDraft::GreaterOrEqual => DurationMatcher::GreaterOrEqualMs(ms),
                    _ => return Err("Unsupported operator for Duration".to_owned()),
                };
                AssertionRule::DurationMs { matcher }
            }
            AssertionKindDraft::Header => AssertionRule::Header {
                name: self.target.trim().to_owned(),
                matcher: build_value_matcher(self.op, &self.expected, false)?,
            },
            AssertionKindDraft::JsonPath => AssertionRule::JsonPath {
                path: self.target.trim().to_owned(),
                matcher: build_value_matcher(self.op, &self.expected, true)?,
            },
            AssertionKindDraft::XmlPath => AssertionRule::XmlPath {
                path: self.target.trim().to_owned(),
                matcher: build_value_matcher(self.op, &self.expected, false)?,
            },
        };

        validate_assertion_rule(&rule)?;
        Ok(rule)
    }
}

fn format_expr(expr: &TestExpr) -> String {
    match expr {
        TestExpr::String(s) => s.clone(),
        TestExpr::Integer(i) => i.to_string(),
        TestExpr::Number(n) => n.clone(),
        TestExpr::Bool(b) => b.to_string(),
        TestExpr::Null => "null".to_owned(),
        TestExpr::CtxPath(segs) => segs.join("."),
    }
}

fn parse_expr(raw: &str, infer_json_scalars: bool) -> TestExpr {
    let trimmed = raw.trim();
    if infer_json_scalars {
        if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
        {
            return TestExpr::String(trimmed[1..trimmed.len() - 1].to_owned());
        }
        if trimmed == "true" {
            return TestExpr::Bool(true);
        }
        if trimmed == "false" {
            return TestExpr::Bool(false);
        }
        if trimmed == "null" {
            return TestExpr::Null;
        }
        if let Ok(i) = trimmed.parse::<i64>() {
            return TestExpr::Integer(i);
        }
        if trimmed.contains('.') && trimmed.parse::<f64>().is_ok_and(|f| f.is_finite()) {
            return TestExpr::Number(trimmed.to_owned());
        }
    }
    TestExpr::String(raw.to_owned())
}

fn decompose_value_matcher(matcher: &ValueMatcher) -> (AssertionOpDraft, String) {
    match matcher {
        ValueMatcher::Exists => (AssertionOpDraft::Exists, String::new()),
        ValueMatcher::NotExists => (AssertionOpDraft::NotExists, String::new()),
        ValueMatcher::IsNull => (AssertionOpDraft::IsNull, String::new()),
        ValueMatcher::NotNull => (AssertionOpDraft::NotNull, String::new()),
        ValueMatcher::Equals(e) => (AssertionOpDraft::Equals, format_expr(e)),
        ValueMatcher::NotEquals(e) => (AssertionOpDraft::NotEquals, format_expr(e)),
        ValueMatcher::LessThan(e) => (AssertionOpDraft::LessThan, format_expr(e)),
        ValueMatcher::LessOrEqual(e) => (AssertionOpDraft::LessOrEqual, format_expr(e)),
        ValueMatcher::GreaterThan(e) => (AssertionOpDraft::GreaterThan, format_expr(e)),
        ValueMatcher::GreaterOrEqual(e) => (AssertionOpDraft::GreaterOrEqual, format_expr(e)),
        ValueMatcher::Contains(e) => (AssertionOpDraft::Contains, format_expr(e)),
        ValueMatcher::StartsWith(e) => (AssertionOpDraft::StartsWith, format_expr(e)),
        ValueMatcher::EndsWith(e) => (AssertionOpDraft::EndsWith, format_expr(e)),
        ValueMatcher::Matches(pat) => (AssertionOpDraft::Matches, pat.clone()),
    }
}

fn build_value_matcher(
    op: AssertionOpDraft,
    expected: &str,
    infer_json_scalars: bool,
) -> Result<ValueMatcher, String> {
    Ok(match op {
        AssertionOpDraft::Exists => ValueMatcher::Exists,
        AssertionOpDraft::NotExists => ValueMatcher::NotExists,
        AssertionOpDraft::IsNull => ValueMatcher::IsNull,
        AssertionOpDraft::NotNull => ValueMatcher::NotNull,
        AssertionOpDraft::Matches => ValueMatcher::Matches(expected.to_owned()),
        AssertionOpDraft::Equals => ValueMatcher::Equals(parse_expr(expected, infer_json_scalars)),
        AssertionOpDraft::NotEquals => {
            ValueMatcher::NotEquals(parse_expr(expected, infer_json_scalars))
        }
        AssertionOpDraft::LessThan => {
            ValueMatcher::LessThan(parse_expr(expected, infer_json_scalars))
        }
        AssertionOpDraft::LessOrEqual => {
            ValueMatcher::LessOrEqual(parse_expr(expected, infer_json_scalars))
        }
        AssertionOpDraft::GreaterThan => {
            ValueMatcher::GreaterThan(parse_expr(expected, infer_json_scalars))
        }
        AssertionOpDraft::GreaterOrEqual => {
            ValueMatcher::GreaterOrEqual(parse_expr(expected, infer_json_scalars))
        }
        AssertionOpDraft::Contains => ValueMatcher::Contains(TestExpr::String(expected.to_owned())),
        AssertionOpDraft::StartsWith => {
            ValueMatcher::StartsWith(TestExpr::String(expected.to_owned()))
        }
        AssertionOpDraft::EndsWith => ValueMatcher::EndsWith(TestExpr::String(expected.to_owned())),
        _ => return Err("Unsupported operator for this assertion kind".to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertion_row_draft_round_trips_rules_and_rejects_invalid_inputs() {
        // Arrange
        let rules = vec![
            AssertionRule::StatusCode {
                matcher: StatusMatcher::Range { min: 200, max: 299 },
            },
            AssertionRule::ContentType {
                matcher: StringMatcher::Contains(TestExpr::String("json".to_owned())),
            },
            AssertionRule::BodySize {
                matcher: NumericMatcher::Bounds {
                    min: Some(10),
                    max: Some(1024),
                },
            },
            AssertionRule::DurationMs {
                matcher: DurationMatcher::LessThanMs(500),
            },
            AssertionRule::Header {
                name: "X-Request-Id".to_owned(),
                matcher: ValueMatcher::Matches("^req-[0-9]+$".to_owned()),
            },
            AssertionRule::JsonPath {
                path: "$.items.length()".to_owned(),
                matcher: ValueMatcher::GreaterOrEqual(TestExpr::Integer(1)),
            },
            AssertionRule::XmlPath {
                path: "/order/item[1]/@sku".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("A1".to_owned())),
            },
        ];

        // Act & Assert
        for rule in &rules {
            let draft = AssertionRowDraft::from_rule(rule);
            assert_eq!(draft.to_rule().expect("valid round-trip"), *rule);
        }

        let bad_xpath = AssertionRowDraft {
            kind: AssertionKindDraft::XmlPath,
            target: "/order/item[0]".to_owned(),
            op: AssertionOpDraft::Exists,
            expected: String::new(),
        };
        assert!(bad_xpath.to_rule().is_err());
    }
}

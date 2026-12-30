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

    /// Returns a sensible initial expected value when switching to this kind/operator.
    #[must_use]
    pub const fn default_expected(self, op: AssertionOpDraft) -> &'static str {
        match (self, op) {
            (Self::StatusCode, AssertionOpDraft::Range) => "200..299",
            (Self::StatusCode, AssertionOpDraft::OneOf) => "200, 201",
            (Self::StatusCode, _) => "200",
            (Self::ContentType, AssertionOpDraft::Matches) => "json|xml",
            (Self::ContentType, _) => "application/json",
            (Self::BodySize, AssertionOpDraft::Bounds) => "1..1048576",
            (Self::BodySize, _) => "0",
            (Self::DurationMs, _) => "500",
            _ => "",
        }
    }

    /// Suggested target presets (`(label, value)`) for Header / JSONPath / XPath rows.
    #[must_use]
    pub const fn target_presets(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Header => &[
                ("Content-Type", "Content-Type"),
                ("Cache-Control", "Cache-Control"),
                ("Location", "Location"),
                ("ETag", "ETag"),
                ("X-Request-Id", "X-Request-Id"),
            ],
            Self::JsonPath => &[
                ("$.id", "$.id"),
                ("$.status", "$.status"),
                ("$.data", "$.data"),
                ("$.items.length()", "$.items.length()"),
            ],
            Self::XmlPath => &[
                ("/root/id", "/root/id"),
                ("/root/item[1]", "/root/item[1]"),
                ("/root/item[1]/@id", "/root/item[1]/@id"),
            ],
            _ => &[],
        }
    }

    /// Suggested expected value presets (`(label, value)`) for this kind and operator.
    #[must_use]
    pub const fn expected_presets(
        self,
        op: AssertionOpDraft,
    ) -> &'static [(&'static str, &'static str)] {
        match (self, op) {
            (Self::StatusCode, AssertionOpDraft::Equals) => &[
                ("200 OK", "200"),
                ("201 Created", "201"),
                ("204 No Content", "204"),
                ("400 Bad Request", "400"),
                ("401 Unauthorized", "401"),
                ("403 Forbidden", "403"),
                ("404 Not Found", "404"),
                ("500 Server Error", "500"),
            ],
            (Self::StatusCode, AssertionOpDraft::Range) => &[
                ("2xx (200..299)", "200..299"),
                ("3xx (300..399)", "300..399"),
                ("4xx (400..499)", "400..499"),
                ("5xx (500..599)", "500..599"),
            ],
            (Self::StatusCode, AssertionOpDraft::OneOf) => &[
                ("200, 201", "200, 201"),
                ("200, 201, 204", "200, 201, 204"),
                ("401, 403", "401, 403"),
            ],
            (Self::ContentType, AssertionOpDraft::Matches) => &[
                ("json|xml", "json|xml"),
                ("^application/json", "^application/json"),
            ],
            (Self::ContentType, _) => &[
                ("application/json", "application/json"),
                ("application/xml", "application/xml"),
                ("text/plain", "text/plain"),
                ("text/html", "text/html"),
                ("application/octet-stream", "application/octet-stream"),
            ],
            (Self::DurationMs, _) => &[
                ("200 ms", "200"),
                ("500 ms", "500"),
                ("1000 ms (1s)", "1000"),
                ("2000 ms (2s)", "2000"),
                ("5000 ms (5s)", "5000"),
            ],
            (Self::BodySize, AssertionOpDraft::Bounds) => &[
                ("1 B .. 64 KiB", "1..65536"),
                ("1 B .. 1 MiB", "1..1048576"),
            ],
            (Self::BodySize, _) => &[
                ("0 B", "0"),
                ("1 KiB (1024)", "1024"),
                ("10 KiB (10240)", "10240"),
                ("1 MiB (1048576)", "1048576"),
            ],
            (Self::JsonPath, AssertionOpDraft::Equals | AssertionOpDraft::NotEquals) => &[
                ("true", "true"),
                ("false", "false"),
                ("null", "null"),
                ("\"ok\"", "\"ok\""),
            ],
            _ => &[],
        }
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
    /// Preserves non-UI AST expressions (such as `TestExpr::CtxPath`) verbatim until the user
    /// modifies `expected`.
    preserved_expr: Option<(String, TestExpr)>,
}

impl AssertionRowDraft {
    /// Creates a new editable assertion row.
    #[must_use]
    pub fn new(
        kind: AssertionKindDraft,
        target: impl Into<String>,
        op: AssertionOpDraft,
        expected: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            target: target.into(),
            op,
            expected: expected.into(),
            preserved_expr: None,
        }
    }

    /// Creates a convenient default `Status Code == 200` assertion row.
    #[must_use]
    pub fn default_status_200() -> Self {
        Self::new(
            AssertionKindDraft::StatusCode,
            "",
            AssertionOpDraft::Equals,
            "200",
        )
    }

    /// Adjusts operator, target, and untouched default expected text when `kind` changes in the UI.
    pub fn on_kind_changed(&mut self, prev_kind: AssertionKindDraft, prev_op: AssertionOpDraft) {
        let prev_default = prev_kind.default_expected(prev_op);
        let cur = self.expected.trim();
        let expected_untouched = cur.is_empty() || cur == prev_default;

        if !self.kind.available_ops().contains(&self.op)
            || (expected_untouched && prev_op == prev_kind.default_op())
        {
            self.op = self.kind.default_op();
        }
        if !self.kind.uses_target() {
            self.target.clear();
        }
        if expected_untouched {
            self.expected = self.kind.default_expected(self.op).to_owned();
            self.preserved_expr = None;
        }
    }

    /// Adjusts untouched default expected text when `op` changes within the same `kind`.
    pub fn on_op_changed(&mut self, prev_op: AssertionOpDraft) {
        let prev_default = self.kind.default_expected(prev_op);
        let cur = self.expected.trim();
        if cur.is_empty() || cur == prev_default {
            self.expected = self.kind.default_expected(self.op).to_owned();
            self.preserved_expr = None;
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
                    preserved_expr: None,
                }
            }
            AssertionRule::ContentType { matcher } => {
                let (op, expected, preserved_expr) = match matcher {
                    StringMatcher::Equals(e) => {
                        let (s, p) = format_expr_for_draft(e, false);
                        (AssertionOpDraft::Equals, s, p)
                    }
                    StringMatcher::Contains(e) => {
                        let (s, p) = format_expr_for_draft(e, false);
                        (AssertionOpDraft::Contains, s, p)
                    }
                    StringMatcher::StartsWith(e) => {
                        let (s, p) = format_expr_for_draft(e, false);
                        (AssertionOpDraft::StartsWith, s, p)
                    }
                    StringMatcher::EndsWith(e) => {
                        let (s, p) = format_expr_for_draft(e, false);
                        (AssertionOpDraft::EndsWith, s, p)
                    }
                    StringMatcher::Matches(pat) => (AssertionOpDraft::Matches, pat.clone(), None),
                };
                Self {
                    kind: AssertionKindDraft::ContentType,
                    target: String::new(),
                    op,
                    expected,
                    preserved_expr,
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
                    preserved_expr: None,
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
                    preserved_expr: None,
                }
            }
            AssertionRule::Header { name, matcher } => {
                let (op, expected, preserved_expr) = decompose_value_matcher(matcher, false);
                Self {
                    kind: AssertionKindDraft::Header,
                    target: name.clone(),
                    op,
                    expected,
                    preserved_expr,
                }
            }
            AssertionRule::JsonPath { path, matcher } => {
                let (op, expected, preserved_expr) = decompose_value_matcher(matcher, true);
                Self {
                    kind: AssertionKindDraft::JsonPath,
                    target: path.clone(),
                    op,
                    expected,
                    preserved_expr,
                }
            }
            AssertionRule::XmlPath { path, matcher } => {
                let (op, expected, preserved_expr) = decompose_value_matcher(matcher, false);
                Self {
                    kind: AssertionKindDraft::XmlPath,
                    target: path.clone(),
                    op,
                    expected,
                    preserved_expr,
                }
            }
        }
    }

    /// Parses and validates this draft row into a canonical [`AssertionRule`].
    pub fn to_rule(&self) -> Result<AssertionRule, String> {
        let rule =
            match self.kind {
                AssertionKindDraft::StatusCode => {
                    let matcher = match self.op {
                        AssertionOpDraft::Equals => {
                            let code = self.expected.trim().parse::<u16>().map_err(|_| {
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
                    let expr = self.resolve_string_expr(&raw);
                    let matcher = match self.op {
                        AssertionOpDraft::Equals => StringMatcher::Equals(expr),
                        AssertionOpDraft::Contains => StringMatcher::Contains(expr),
                        AssertionOpDraft::StartsWith => StringMatcher::StartsWith(expr),
                        AssertionOpDraft::EndsWith => StringMatcher::EndsWith(expr),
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
                            let bytes = self.expected.trim().parse::<i64>().map_err(|_| {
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
                    matcher: build_value_matcher(
                        self.op,
                        &self.expected,
                        false,
                        self.preserved_expr.as_ref(),
                    )?,
                },
                AssertionKindDraft::JsonPath => AssertionRule::JsonPath {
                    path: self.target.trim().to_owned(),
                    matcher: build_value_matcher(
                        self.op,
                        &self.expected,
                        true,
                        self.preserved_expr.as_ref(),
                    )?,
                },
                AssertionKindDraft::XmlPath => AssertionRule::XmlPath {
                    path: self.target.trim().to_owned(),
                    matcher: build_value_matcher(
                        self.op,
                        &self.expected,
                        false,
                        self.preserved_expr.as_ref(),
                    )?,
                },
            };

        validate_assertion_rule(&rule)?;
        Ok(rule)
    }

    fn resolve_string_expr(&self, fallback: &str) -> TestExpr {
        if let Some((ref display, ref expr)) = self.preserved_expr
            && self.expected == *display
        {
            return expr.clone();
        }
        TestExpr::String(fallback.to_owned())
    }
}

fn needs_json_string_quoting(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed != s {
        return true;
    }
    if trimmed.is_empty() {
        return false;
    }
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        return true;
    }
    if matches!(trimmed, "true" | "false" | "null") {
        return true;
    }
    if trimmed.parse::<i64>().is_ok() {
        return true;
    }
    trimmed.contains('.') && trimmed.parse::<f64>().is_ok_and(|f| f.is_finite())
}

fn format_expr_for_draft(
    expr: &TestExpr,
    infer_json_scalars: bool,
) -> (String, Option<(String, TestExpr)>) {
    match expr {
        TestExpr::String(s) => {
            if infer_json_scalars && needs_json_string_quoting(s) {
                let quoted = serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""));
                (quoted, None)
            } else {
                (s.clone(), None)
            }
        }
        TestExpr::Integer(i) => {
            let s = i.to_string();
            let preserved = (!infer_json_scalars).then(|| (s.clone(), expr.clone()));
            (s, preserved)
        }
        TestExpr::Number(n) => {
            let preserved = (!infer_json_scalars).then(|| (n.clone(), expr.clone()));
            (n.clone(), preserved)
        }
        TestExpr::Bool(b) => {
            let s = b.to_string();
            let preserved = (!infer_json_scalars).then(|| (s.clone(), expr.clone()));
            (s, preserved)
        }
        TestExpr::Null => {
            let s = "null".to_owned();
            let preserved = (!infer_json_scalars).then(|| (s.clone(), expr.clone()));
            (s, preserved)
        }
        TestExpr::CtxPath(segs) => {
            let s = segs.join(".");
            (s.clone(), Some((s, expr.clone())))
        }
    }
}

fn parse_expr(
    raw: &str,
    infer_json_scalars: bool,
    preserved_expr: Option<&(String, TestExpr)>,
) -> TestExpr {
    if let Some((display, expr)) = preserved_expr
        && raw == display
    {
        return expr.clone();
    }
    let trimmed = raw.trim();
    if infer_json_scalars {
        if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
            if let Ok(unescaped) = serde_json::from_str::<String>(trimmed) {
                return TestExpr::String(unescaped);
            }
            return TestExpr::String(trimmed[1..trimmed.len() - 1].to_owned());
        }
        if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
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

fn decompose_value_matcher(
    matcher: &ValueMatcher,
    infer_json_scalars: bool,
) -> (AssertionOpDraft, String, Option<(String, TestExpr)>) {
    match matcher {
        ValueMatcher::Exists => (AssertionOpDraft::Exists, String::new(), None),
        ValueMatcher::NotExists => (AssertionOpDraft::NotExists, String::new(), None),
        ValueMatcher::IsNull => (AssertionOpDraft::IsNull, String::new(), None),
        ValueMatcher::NotNull => (AssertionOpDraft::NotNull, String::new(), None),
        ValueMatcher::Equals(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::Equals, s, p)
        }
        ValueMatcher::NotEquals(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::NotEquals, s, p)
        }
        ValueMatcher::LessThan(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::LessThan, s, p)
        }
        ValueMatcher::LessOrEqual(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::LessOrEqual, s, p)
        }
        ValueMatcher::GreaterThan(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::GreaterThan, s, p)
        }
        ValueMatcher::GreaterOrEqual(e) => {
            let (s, p) = format_expr_for_draft(e, infer_json_scalars);
            (AssertionOpDraft::GreaterOrEqual, s, p)
        }
        ValueMatcher::Contains(e) => {
            let (s, p) = format_expr_for_draft(e, false);
            (AssertionOpDraft::Contains, s, p)
        }
        ValueMatcher::StartsWith(e) => {
            let (s, p) = format_expr_for_draft(e, false);
            (AssertionOpDraft::StartsWith, s, p)
        }
        ValueMatcher::EndsWith(e) => {
            let (s, p) = format_expr_for_draft(e, false);
            (AssertionOpDraft::EndsWith, s, p)
        }
        ValueMatcher::Matches(pat) => (AssertionOpDraft::Matches, pat.clone(), None),
    }
}

fn build_value_matcher(
    op: AssertionOpDraft,
    expected: &str,
    infer_json_scalars: bool,
    preserved_expr: Option<&(String, TestExpr)>,
) -> Result<ValueMatcher, String> {
    Ok(match op {
        AssertionOpDraft::Exists => ValueMatcher::Exists,
        AssertionOpDraft::NotExists => ValueMatcher::NotExists,
        AssertionOpDraft::IsNull => ValueMatcher::IsNull,
        AssertionOpDraft::NotNull => ValueMatcher::NotNull,
        AssertionOpDraft::Matches => ValueMatcher::Matches(expected.to_owned()),
        AssertionOpDraft::Equals => {
            ValueMatcher::Equals(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::NotEquals => {
            ValueMatcher::NotEquals(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::LessThan => {
            ValueMatcher::LessThan(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::LessOrEqual => {
            ValueMatcher::LessOrEqual(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::GreaterThan => {
            ValueMatcher::GreaterThan(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::GreaterOrEqual => {
            ValueMatcher::GreaterOrEqual(parse_expr(expected, infer_json_scalars, preserved_expr))
        }
        AssertionOpDraft::Contains => {
            ValueMatcher::Contains(parse_expr(expected, false, preserved_expr))
        }
        AssertionOpDraft::StartsWith => {
            ValueMatcher::StartsWith(parse_expr(expected, false, preserved_expr))
        }
        AssertionOpDraft::EndsWith => {
            ValueMatcher::EndsWith(parse_expr(expected, false, preserved_expr))
        }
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
            AssertionRule::JsonPath {
                path: "$.status".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("null".to_owned())),
            },
            AssertionRule::JsonPath {
                path: "$.zip".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("01234".to_owned())),
            },
            AssertionRule::JsonPath {
                path: "$.flag_str".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("true".to_owned())),
            },
            AssertionRule::JsonPath {
                path: "$.quoted".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("\"hi\"".to_owned())),
            },
            AssertionRule::JsonPath {
                path: "$.ctx_ref".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::CtxPath(vec![
                    "ctx".to_owned(),
                    "account_id".to_owned(),
                ])),
            },
            AssertionRule::XmlPath {
                path: "/order/item[1]/@sku".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::String("A1".to_owned())),
            },
        ];

        // Act & Assert
        for rule in &rules {
            let draft = AssertionRowDraft::from_rule(rule);
            let round_tripped = draft.to_rule().expect("valid round-trip");
            assert_eq!(round_tripped, *rule);
            // Second round-trip guarantees idempotence after repeated saves.
            let second = AssertionRowDraft::from_rule(&round_tripped)
                .to_rule()
                .expect("second round-trip");
            assert_eq!(second, *rule);
        }

        // Kind switching replaces untouched defaults (e.g. Status 200 -> Content-Type application/json)
        let mut row = AssertionRowDraft::default_status_200();
        let prev_kind = row.kind;
        let prev_op = row.op;
        row.kind = AssertionKindDraft::ContentType;
        row.on_kind_changed(prev_kind, prev_op);
        assert_eq!(row.op, AssertionOpDraft::Contains);
        assert_eq!(row.expected, "application/json");

        let bad_xpath = AssertionRowDraft::new(
            AssertionKindDraft::XmlPath,
            "/order/item[0]",
            AssertionOpDraft::Exists,
            "",
        );
        assert!(bad_xpath.to_rule().is_err());
    }
}

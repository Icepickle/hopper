//! Canonical serializable AST and evaluators for Hopper's declarative API testing & chaining
//! model (see `docs/0006-declarative-api-testing-and-dsl.md` and `docs/test-dsl-specification.md`).

pub mod eval;
pub mod query;

pub use eval::{
    ExtractionError, TestContext, evaluate_assertions, evaluate_assertions_with_ctx_param,
    evaluate_extractions, is_sensitive_response_header, validate_assertion_rule,
    validate_extract_rule,
};
pub use query::{
    QueryError, XmlDocument, query_json_path, query_xml_path, validate_json_path, validate_xml_path,
};

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    Collection, CollectionId, DomainError, Folder, FolderId, RequestId, validate_non_blank,
};

/// Current schema version for serialized [`TestRunReport`] JSON documents.
pub const TEST_REPORT_SCHEMA_VERSION: u32 = 1;

/// Stable unique identifier for a named [`TestCase`] inside a collection, folder, or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TestCaseId(Uuid);

impl TestCaseId {
    /// Generates a new random test case identifier.
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for TestCaseId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TestCaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Declarative assertions, extractions, named test cases, and top-level `when` entrypoints
/// attached to a [`crate::Collection`], [`crate::Folder`], or [`crate::ApiRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSuite {
    /// Request-level inline assertions executed automatically on normal Send / Request test runs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_assertions: Vec<AssertionRule>,
    /// Request-level inline response extraction blocks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_extractions: Vec<ExtractBlock>,
    /// Named `define` test cases owned by this scope. Definitions are reusable building blocks and
    /// run only when invoked via a top-level `when` entrypoint or from another test case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cases: Vec<TestCase>,
    /// Top-level `when` invocations executed when **Run Tests** runs on this scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<TestInvocation>,
}

/// Top-level `when <case> [with { ... }] [as <alias>]` invocation in a [`TestSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestInvocation {
    pub target_case_id: TestCaseId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub with: Vec<TestVarBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

/// Top-level `extract(<format>) { ... } [as <alias>]` block on a Request [`TestSuite`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractBlock {
    pub format: ExtractFormat,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<ExtractRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

impl TestSuite {
    /// Returns `true` when no assertions, extractions, named test cases, or entrypoints are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inline_assertions.is_empty()
            && self.inline_extractions.is_empty()
            && self.cases.is_empty()
            && self.entrypoints.is_empty()
    }

    /// Returns `true` when at least one assertion, named test case, or entrypoint is configured.
    #[must_use]
    pub fn has_tests(&self) -> bool {
        !self.inline_assertions.is_empty() || !self.cases.is_empty() || !self.entrypoints.is_empty()
    }

    /// Returns `true` when at least one runnable inline assertion, inline extraction, or top-level
    /// `when` entrypoint is configured (excluding dormant `define` helpers that are not invoked at
    /// this scope).
    #[must_use]
    pub fn has_runnable_tests(&self) -> bool {
        !self.inline_assertions.is_empty()
            || !self.inline_extractions.is_empty()
            || !self.entrypoints.is_empty()
    }

    /// Deep-clones this test suite while minting fresh [`TestCaseId`]s for every owned [`TestCase`]
    /// and remapping downward [`RequestId`] / [`TestCaseId`] references using `req_map` and
    /// `case_map`.
    ///
    /// Newly minted `(old_case_id -> new_case_id)` entries are recorded into `case_map` so parent
    /// scopes remapped afterward automatically point to the cloned cases.
    #[must_use]
    pub fn clone_with_remapped_ids(
        &self,
        req_map: &HashMap<RequestId, RequestId>,
        case_map: &mut HashMap<TestCaseId, TestCaseId>,
    ) -> Self {
        // Pass 1: allocate fresh IDs for all sibling cases in this suite first so sibling `when`
        // references resolve cleanly regardless of declaration order.
        let mut minted_ids = Vec::with_capacity(self.cases.len());
        for case in &self.cases {
            let fresh_id = TestCaseId::new();
            case_map.insert(case.id, fresh_id);
            minted_ids.push(fresh_id);
        }

        // Pass 2: clone steps and remap RequestId + TestCaseId targets.
        let cases = self
            .cases
            .iter()
            .zip(minted_ids)
            .map(|(case, fresh_id)| TestCase {
                id: fresh_id,
                name: case.name.clone(),
                ctx_param: case.ctx_param.clone(),
                steps: case
                    .steps
                    .iter()
                    .map(|step| step.clone_with_remapped_ids(req_map, case_map))
                    .collect(),
                return_value: case.return_value.clone(),
            })
            .collect();

        let entrypoints = self
            .entrypoints
            .iter()
            .map(|inv| TestInvocation {
                target_case_id: case_map
                    .get(&inv.target_case_id)
                    .copied()
                    .unwrap_or(inv.target_case_id),
                with: inv.with.clone(),
                alias: inv.alias.clone(),
            })
            .collect();

        Self {
            inline_assertions: self.inline_assertions.clone(),
            inline_extractions: self.inline_extractions.clone(),
            cases,
            entrypoints,
        }
    }
}

/// Named reusable test case (`define <name>(<ctx_param>) ... end`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCase {
    pub id: TestCaseId,
    pub name: String,
    #[serde(default = "default_ctx_param")]
    pub ctx_param: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<TestStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_value: Option<ReturnExpr>,
}

fn default_ctx_param() -> String {
    "ctx".to_owned()
}

impl TestCase {
    /// Creates a new empty [`TestCase`] with a generated [`TestCaseId`].
    pub fn new(name: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            id: TestCaseId::new(),
            name: validate_non_blank("test case", name)?,
            ctx_param: default_ctx_param(),
            steps: Vec::new(),
            return_value: None,
        })
    }
}

/// Single executable statement inside a [`TestCase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TestStep {
    /// Invokes a same-level or lower-level `define`d test case, short-circuiting on failure and
    /// merging returned values into `ctx` (or under `ctx.<alias>` when `alias` is `Some`).
    When {
        target_case_id: TestCaseId,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        with: Vec<TestVarBinding>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
    },
    /// Executes a descendant request with optional ephemeral runtime variable overrides.
    UseRequest {
        request_id: RequestId,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        with: Vec<TestVarBinding>,
    },
    /// Applies ephemeral runtime overrides to the owning request inside a request-level `define`.
    WithOverrides {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entries: Vec<TestVarBinding>,
    },
    /// Evaluates one or more assertions against the most recent response.
    Expect {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        assertions: Vec<AssertionRule>,
    },
    /// Extracts values from the most recent response into `ctx` (or `ctx.<alias>`).
    Extract {
        format: ExtractFormat,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entries: Vec<ExtractRule>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alias: Option<String>,
    },
}

impl TestStep {
    fn clone_with_remapped_ids(
        &self,
        req_map: &HashMap<RequestId, RequestId>,
        case_map: &HashMap<TestCaseId, TestCaseId>,
    ) -> Self {
        match self {
            Self::When {
                target_case_id,
                with,
                alias,
            } => Self::When {
                target_case_id: case_map
                    .get(target_case_id)
                    .copied()
                    .unwrap_or(*target_case_id),
                with: with.clone(),
                alias: alias.clone(),
            },
            Self::UseRequest { request_id, with } => Self::UseRequest {
                request_id: req_map.get(request_id).copied().unwrap_or(*request_id),
                with: with.clone(),
            },
            Self::WithOverrides { entries } => Self::WithOverrides {
                entries: entries.clone(),
            },
            Self::Expect { assertions } => Self::Expect {
                assertions: assertions.clone(),
            },
            Self::Extract {
                format,
                entries,
                alias,
            } => Self::Extract {
                format: *format,
                entries: entries.clone(),
                alias: alias.clone(),
            },
        }
    }
}

/// Optional `return` payload emitted by a [`TestCase`] when all preceding expectations pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReturnExpr {
    /// Extracts and returns fields from the last HTTP response (`return extract(json) { ... }`).
    Extract {
        format: ExtractFormat,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entries: Vec<ExtractRule>,
    },
    /// Returns an explicit map of expressions (`return { key: expr }`).
    Object {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entries: Vec<TestVarBinding>,
    },
}

/// Key-expression binding used in `with { ... }` and `return { ... }` blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestVarBinding {
    pub key: String,
    pub value: TestExpr,
}

/// Value expression supported inside `with`, `expect`, and `return` blocks.
///
/// Decimal literals are stored canonically as strings (`Number`) to preserve exact DSL formatting
/// and `Eq` across the entire [`crate::Collection`] AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestExpr {
    String(String),
    Integer(i64),
    Number(String),
    Bool(bool),
    Null,
    CtxPath(Vec<String>),
}

/// Supported response extraction formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractFormat {
    Json,
    Xml,
    Header,
}

/// Single extraction binding inside `extract(<format>) { [secret] key: 'path' }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractRule {
    pub key: String,
    pub path: String,
    #[serde(default)]
    pub secret: bool,
}

/// Single declarative assertion inside an `expect { ... }` block or request inline assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AssertionRule {
    StatusCode { matcher: StatusMatcher },
    ContentType { matcher: StringMatcher },
    BodySize { matcher: NumericMatcher },
    DurationMs { matcher: DurationMatcher },
    Header { name: String, matcher: ValueMatcher },
    JsonPath { path: String, matcher: ValueMatcher },
    XmlPath { path: String, matcher: ValueMatcher },
}

/// Matcher for HTTP response status codes (`200`, `200..299`, `[200, 201]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusMatcher {
    Exact(u16),
    Range { min: u16, max: u16 },
    OneOf(Vec<u16>),
}

/// Matcher for string fields such as `contentType`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringMatcher {
    Equals(TestExpr),
    Contains(TestExpr),
    StartsWith(TestExpr),
    EndsWith(TestExpr),
    Matches(String),
}

/// Matcher for integer byte sizes (`size`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericMatcher {
    Equals(i64),
    NotEquals(i64),
    LessThan(i64),
    LessOrEqual(i64),
    GreaterThan(i64),
    GreaterOrEqual(i64),
    Bounds {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<i64>,
    },
}

/// Matcher for response latency (`duration`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DurationMatcher {
    LessThanMs(u64),
    LessOrEqualMs(u64),
    GreaterThanMs(u64),
    GreaterOrEqualMs(u64),
}

/// Matcher for response headers, JSONPath values, and 1-based XPath values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueMatcher {
    Exists,
    NotExists,
    IsNull,
    NotNull,
    Equals(TestExpr),
    NotEquals(TestExpr),
    LessThan(TestExpr),
    LessOrEqual(TestExpr),
    GreaterThan(TestExpr),
    GreaterOrEqual(TestExpr),
    Contains(TestExpr),
    StartsWith(TestExpr),
    EndsWith(TestExpr),
    Matches(String),
}

/// Secret-redacted outcome of a single evaluated [`AssertionRule`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionResult {
    pub label: String,
    pub passed: bool,
    pub expected: String,
    pub actual: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Final 3-state execution status of a single inline request test or named [`TestCase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestCaseStatus {
    Passed,
    Failed,
    Inconclusive,
}

/// Outcome of running a single inline request test or named [`TestCase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestCaseRunResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<TestCaseId>,
    pub name: String,
    pub scope_label: String,
    pub passed: bool,
    /// Explicit 3-state outcome (`Passed` / `Failed` / `Inconclusive`). Optional for
    /// backwards-compatible deserialization of legacy v1 reports that only carried `passed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TestCaseStatus>,
    pub duration_ms: u64,
    #[serde(default)]
    pub assertions: Vec<AssertionResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TestCaseRunResult {
    /// Resolves the canonical [`TestCaseStatus`], deriving from `passed` when `status` is absent
    /// in legacy v1 JSON.
    #[must_use]
    pub const fn effective_status(&self) -> TestCaseStatus {
        match self.status {
            Some(status) => status,
            None if self.passed => TestCaseStatus::Passed,
            None => TestCaseStatus::Failed,
        }
    }

    /// Constructs a [`TestCaseRunResult`] keeping `passed` and `status` strictly consistent.
    #[must_use]
    pub fn with_status(
        case_id: Option<TestCaseId>,
        name: impl Into<String>,
        scope_label: impl Into<String>,
        status: TestCaseStatus,
        duration_ms: u64,
        assertions: Vec<AssertionResult>,
        error: Option<String>,
    ) -> Self {
        Self {
            case_id,
            name: name.into(),
            scope_label: scope_label.into(),
            passed: status == TestCaseStatus::Passed,
            status: Some(status),
            duration_ms,
            assertions,
            error,
        }
    }
}

/// Versioned, secret-redacted aggregate report emitted by test runs (for UI, CLI, and external
/// JSON-over-stdio reporters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestRunReport {
    pub schema_version: u32,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    #[serde(default)]
    pub inconclusive_cases: usize,
    pub total_assertions: usize,
    pub passed_assertions: usize,
    pub failed_assertions: usize,
    pub duration_ms: u64,
    #[serde(default)]
    pub results: Vec<TestCaseRunResult>,
}

impl TestRunReport {
    /// Aggregates `results` into a stamped [`TestRunReport`] summary.
    #[must_use]
    pub fn from_results(results: Vec<TestCaseRunResult>, duration_ms: u64) -> Self {
        let total_cases = results.len();
        let passed_cases = results
            .iter()
            .filter(|r| r.effective_status() == TestCaseStatus::Passed)
            .count();
        let inconclusive_cases = results
            .iter()
            .filter(|r| r.effective_status() == TestCaseStatus::Inconclusive)
            .count();
        let failed_cases = total_cases.saturating_sub(passed_cases + inconclusive_cases);
        let total_assertions: usize = results.iter().map(|r| r.assertions.len()).sum();
        let passed_assertions: usize = results
            .iter()
            .flat_map(|r| r.assertions.iter())
            .filter(|a| a.passed)
            .count();
        let failed_assertions = total_assertions - passed_assertions;

        Self {
            schema_version: TEST_REPORT_SCHEMA_VERSION,
            total_cases,
            passed_cases,
            failed_cases,
            inconclusive_cases,
            total_assertions,
            passed_assertions,
            failed_assertions,
            duration_ms,
            results,
        }
    }

    /// Returns `true` only when every case in the report passed (neither failed nor inconclusive).
    #[must_use]
    pub const fn all_passed(&self) -> bool {
        self.failed_cases == 0 && self.inconclusive_cases == 0
    }
}

/// Identifies a request with inline assertions queued for bottom-up test execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineTestTarget {
    pub collection_id: CollectionId,
    pub request_id: RequestId,
    pub request_name: String,
    pub scope_label: String,
}

/// Collects all requests that have inline assertions at or below the selected scope in **bottom-up**
/// order (innermost subfolders first, then parent folders, then collection root requests).
#[must_use]
pub fn collect_bottom_up_inline_request_tests(
    collection: &Collection,
    folder_id: Option<FolderId>,
    request_id: Option<RequestId>,
) -> Vec<InlineTestTarget> {
    let mut out = Vec::new();
    let col_id = collection.id();

    if let Some(req_id) = request_id {
        if let Some(req) = collection.find_request(req_id)
            && !req.tests().inline_assertions.is_empty()
        {
            out.push(InlineTestTarget {
                collection_id: col_id,
                request_id: req.id(),
                request_name: req.name().to_owned(),
                scope_label: format!("Request: {}", req.name()),
            });
        }
        return out;
    }

    if let Some(fid) = folder_id {
        if let Some(folder) = collection.find_folder(fid) {
            collect_folder_inline_tests_bottom_up(col_id, folder, &mut out);
        }
        return out;
    }

    for folder in collection.folders() {
        collect_folder_inline_tests_bottom_up(col_id, folder, &mut out);
    }
    for req in collection.requests() {
        if !req.tests().inline_assertions.is_empty() {
            out.push(InlineTestTarget {
                collection_id: col_id,
                request_id: req.id(),
                request_name: req.name().to_owned(),
                scope_label: format!("Collection: {} / {}", collection.name(), req.name()),
            });
        }
    }
    out
}

fn collect_folder_inline_tests_bottom_up(
    collection_id: CollectionId,
    folder: &Folder,
    out: &mut Vec<InlineTestTarget>,
) {
    // Bottom-up: deepest nested subfolders first, then direct requests in this folder.
    for sub in folder.folders() {
        collect_folder_inline_tests_bottom_up(collection_id, sub, out);
    }
    for req in folder.requests() {
        if !req.tests().inline_assertions.is_empty() {
            out.push(InlineTestTarget {
                collection_id,
                request_id: req.id(),
                request_name: req.name().to_owned(),
                scope_label: format!("Folder: {} / {}", folder.name(), req.name()),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_case_new_rejects_blank_name() {
        // Arrange & Act
        let err = TestCase::new("   ").expect_err("blank name must fail");

        // Assert
        assert!(matches!(err, DomainError::EmptyName { .. }));
    }

    #[test]
    fn test_run_report_aggregates_case_and_assertion_counts() {
        // Arrange
        let results = vec![
            TestCaseRunResult::with_status(
                None,
                "Health",
                "Request: Health",
                TestCaseStatus::Passed,
                15,
                vec![AssertionResult {
                    label: "code".to_owned(),
                    passed: true,
                    expected: "200".to_owned(),
                    actual: "200".to_owned(),
                    message: None,
                }],
                None,
            ),
            TestCaseRunResult::with_status(
                Some(TestCaseId::new()),
                "Create Order",
                "Folder: Orders",
                TestCaseStatus::Failed,
                42,
                vec![
                    AssertionResult {
                        label: "code".to_owned(),
                        passed: true,
                        expected: "201".to_owned(),
                        actual: "201".to_owned(),
                        message: None,
                    },
                    AssertionResult {
                        label: "json $.id".to_owned(),
                        passed: false,
                        expected: "exists".to_owned(),
                        actual: "<missing>".to_owned(),
                        message: Some("path $.id not found".to_owned()),
                    },
                ],
                None,
            ),
        ];

        // Act
        let report = TestRunReport::from_results(results, 57);

        // Assert
        assert_eq!(report.schema_version, TEST_REPORT_SCHEMA_VERSION);
        assert_eq!(report.total_cases, 2);
        assert_eq!(report.passed_cases, 1);
        assert_eq!(report.failed_cases, 1);
        assert_eq!(report.total_assertions, 3);
        assert_eq!(report.passed_assertions, 2);
        assert_eq!(report.failed_assertions, 1);
        assert!(!report.all_passed());
    }

    #[test]
    fn collect_bottom_up_inline_request_tests_orders_deepest_subfolders_before_parents_and_root() {
        use crate::{ApiRequest, HttpMethod};

        let status_200 = TestSuite {
            inline_assertions: vec![AssertionRule::StatusCode {
                matcher: StatusMatcher::Exact(200),
            }],
            ..TestSuite::default()
        };

        // Arrange
        let mut col = Collection::new("Shop").expect("collection");
        let mut root_req = ApiRequest::new("Root Health", HttpMethod::Get, "https://a.test/health")
            .expect("root req");
        root_req.set_tests(status_200.clone());
        let root_no_tests = ApiRequest::new("No Tests", HttpMethod::Get, "https://a.test/plain")
            .expect("plain req");
        col.add_request(root_req);
        col.add_request(root_no_tests);

        let mut parent = Folder::new("Orders").expect("parent folder");
        let mut parent_req = ApiRequest::new("List Orders", HttpMethod::Get, "https://a.test/o")
            .expect("parent req");
        parent_req.set_tests(status_200.clone());
        parent.add_request(parent_req);

        let mut child = Folder::new("Items").expect("child folder");
        let mut child_req =
            ApiRequest::new("Get Item", HttpMethod::Get, "https://a.test/o/1").expect("child req");
        child_req.set_tests(status_200);
        let child_req_id = child_req.id();
        child.add_request(child_req);
        let child_id = child.id();
        parent.add_folder(child);
        let parent_id = parent.id();
        col.add_folder(parent);

        // Act
        let all_targets = collect_bottom_up_inline_request_tests(&col, None, None);
        let folder_targets = collect_bottom_up_inline_request_tests(&col, Some(parent_id), None);
        let single_target =
            collect_bottom_up_inline_request_tests(&col, Some(child_id), Some(child_req_id));

        // Assert
        let names: Vec<&str> = all_targets
            .iter()
            .map(|t| t.request_name.as_str())
            .collect();
        assert_eq!(names, vec!["Get Item", "List Orders", "Root Health"]);

        let folder_names: Vec<&str> = folder_targets
            .iter()
            .map(|t| t.request_name.as_str())
            .collect();
        assert_eq!(folder_names, vec!["Get Item", "List Orders"]);
        assert_eq!(single_target.len(), 1);
        assert_eq!(single_target[0].request_name, "Get Item");
    }
}

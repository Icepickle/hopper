//! Hopper Test DSL lexer, parser, downward-only static validator, cycle checker, and canonical
//! formatter (see `docs/0006-declarative-api-testing-and-dsl.md` and
//! `docs/test-dsl-specification.md`).

mod format;
mod lexer;
mod parser;
mod runner;
mod scope;
mod validate;

use std::fmt;

use hopper_core::{Collection, FolderId, RequestId, TestSuite, TreeScope};

pub use format::{format_cases_and_entrypoints, format_suite};
pub use lexer::ScriptSpan;
pub use parser::{
    ParsedExtractBlock, ParsedInvocation, ParsedScript, ParsedStep, ParsedTestCase, parse_dsl,
};
pub use runner::{SuiteRunOutput, run_test_suite};
pub use validate::{validate_collection_tests, validate_scope_tests};

/// Ownership scope of a Hopper Test DSL script inside a [`Collection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptScope {
    Collection,
    Folder(FolderId),
    Request(RequestId),
}

impl From<ScriptScope> for TreeScope {
    fn from(scope: ScriptScope) -> Self {
        match scope {
            ScriptScope::Collection => Self::Collection,
            ScriptScope::Folder(fid) => Self::Folder(fid),
            ScriptScope::Request(rid) => Self::Request(rid),
        }
    }
}

/// Syntax, scoping, pre-flight rule, or cycle-detection diagnostic emitted during DSL compilation
/// or collection validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptDiagnostic {
    pub span: Option<ScriptSpan>,
    pub message: String,
}

impl fmt::Display for ScriptDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.span {
            Some(span) => write!(f, "{span}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

/// Parses, resolves downward-only references, validates all assertion/extraction rules and static
/// recursion cycles, and returns the canonical [`TestSuite`] AST for `scope` inside `collection`.
///
/// Existing [`hopper_core::TestCaseId`]s are preserved when `define` case names match previously
/// stored cases at `scope`, keeping parent `when` references intact across edits.
pub fn compile_script(
    collection: &Collection,
    scope: ScriptScope,
    source: &str,
) -> Result<TestSuite, Vec<ScriptDiagnostic>> {
    let parsed = parse_dsl(source)?;
    validate::resolve_and_validate_script(collection, scope, parsed)
}

//! Versioned JSON envelopes (`schema_version: 1`), JUnit XML formatting, and atomic file output.

use std::fmt::Write as _;
use std::path::Path;

use hopper_core::{TestCaseStatus, TestRunReport};
use hopper_storage::write_file_atomically;
use serde::Serialize;

use crate::error::CliError;

/// Current top-level JSON schema version for all `hopper-cli --format json` payloads.
pub const CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Versioned top-level envelope for structured `--format json` CLI output.
#[derive(Debug, Serialize)]
pub struct JsonEnvelope<T: Serialize> {
    pub schema_version: u32,
    pub command: &'static str,
    pub data: T,
}

impl<T: Serialize> JsonEnvelope<T> {
    #[must_use]
    pub const fn new(command: &'static str, data: T) -> Self {
        Self {
            schema_version: CLI_JSON_SCHEMA_VERSION,
            command,
            data,
        }
    }

    pub fn to_json_pretty(&self) -> Result<String, CliError> {
        serde_json::to_string_pretty(self)
            .map_err(|err| CliError::failure("serialization_error", err.to_string()))
    }
}

/// One executed `(collection, environment)` test suite entry rendered in CLI reports and JUnit XML.
#[derive(Debug, Clone, Serialize)]
pub struct SuiteExecutionRecord {
    pub collection_id: String,
    pub collection_name: String,
    pub environment: String,
    pub scope: String,
    pub report: TestRunReport,
}

/// Formats one or more executed [`SuiteExecutionRecord`]s into standard JUnit XML.
///
/// - `Passed` → `<testcase .../>`
/// - `Failed` → `<testcase ...><failure message="...">...</failure></testcase>`
/// - `Inconclusive` → `<testcase ...><skipped type="Inconclusive" message="..."/></testcase>`
///
/// All attributes and text nodes are XML-escaped with invalid XML 1.0 control characters stripped.
/// Secrets remain redacted because [`TestRunReport`] only stores secret-redacted values.
#[must_use]
pub fn format_junit_xml(suites: &[SuiteExecutionRecord]) -> String {
    let total_tests: usize = suites.iter().map(|s| s.report.total_cases).sum();
    let total_failures: usize = suites.iter().map(|s| s.report.failed_cases).sum();
    let total_skipped: usize = suites.iter().map(|s| s.report.inconclusive_cases).sum();
    let total_ms: u64 = suites.iter().map(|s| s.report.duration_ms).sum();

    let mut xml = String::new();
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    xml.push('\n');
    let _ = writeln!(
        xml,
        r#"<testsuites tests="{total_tests}" failures="{total_failures}" skipped="{total_skipped}" time="{:.3}">"#,
        total_ms as f64 / 1000.0
    );

    for suite in suites {
        let suite_name = format!("{} [{}]", suite.collection_name, suite.environment);
        let _ = writeln!(
            xml,
            r#"  <testsuite name="{}" tests="{}" failures="{}" skipped="{}" time="{:.3}">"#,
            escape_xml(&suite_name),
            suite.report.total_cases,
            suite.report.failed_cases,
            suite.report.inconclusive_cases,
            suite.report.duration_ms as f64 / 1000.0
        );

        for case in &suite.report.results {
            let classname = escape_xml(&case.scope_label);
            let name = escape_xml(&case.name);
            let time_s = case.duration_ms as f64 / 1000.0;

            match case.effective_status() {
                TestCaseStatus::Passed => {
                    let _ = writeln!(
                        xml,
                        r#"    <testcase classname="{classname}" name="{name}" time="{time_s:.3}"/>"#
                    );
                }
                TestCaseStatus::Failed => {
                    let mut detail_lines = Vec::new();
                    if let Some(err) = &case.error {
                        detail_lines.push(err.clone());
                    }
                    for a in &case.assertions {
                        if !a.passed {
                            detail_lines.push(format!(
                                "{}: expected {}, got {}",
                                a.label, a.expected, a.actual
                            ));
                        }
                    }
                    let summary = detail_lines
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "test case failed".to_owned());
                    let body = detail_lines.join("\n");
                    let _ = writeln!(
                        xml,
                        r#"    <testcase classname="{classname}" name="{name}" time="{time_s:.3}">"#
                    );
                    let _ = writeln!(
                        xml,
                        r#"      <failure message="{}">{}</failure>"#,
                        escape_xml(&summary),
                        escape_xml(&body)
                    );
                    xml.push_str("    </testcase>\n");
                }
                TestCaseStatus::Inconclusive => {
                    let msg = case
                        .error
                        .as_deref()
                        .unwrap_or("test case could not be evaluated (inconclusive)");
                    let _ = writeln!(
                        xml,
                        r#"    <testcase classname="{classname}" name="{name}" time="{time_s:.3}">"#
                    );
                    let _ = writeln!(
                        xml,
                        r#"      <skipped type="Inconclusive" message="{}"/>"#,
                        escape_xml(msg)
                    );
                    xml.push_str("    </testcase>\n");
                }
            }
        }

        xml.push_str("  </testsuite>\n");
    }

    xml.push_str("</testsuites>\n");
    xml
}

/// Escapes XML 1.0 special characters and strips illegal XML control characters.
#[must_use]
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Strip illegal XML 1.0 control characters (keep tab, LF, CR).
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

/// Atomically writes `content` to `path`, creating any missing parent directories first.
pub async fn write_output_file_atomically(path: &Path, content: &[u8]) -> Result<(), CliError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    write_file_atomically(parent, path.to_path_buf(), content.to_vec())
        .await
        .map_err(|err| {
            CliError::failure(
                "io_error",
                format!("failed writing '{}': {err}", path.display()),
            )
        })
}

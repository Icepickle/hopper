//! Structured CLI error types, exit codes, and versioned JSON error payloads.

use hopper_core::AmbiguousCandidate;
use serde::Serialize;

use crate::output::CLI_JSON_SCHEMA_VERSION;

/// Exit code `0`: command succeeded cleanly.
pub const EXIT_OK: u8 = 0;
/// Exit code `1`: expected runtime/domain failure (test failure, validation error, vault error, I/O).
pub const EXIT_FAILURE: u8 = 1;
/// Exit code `2`: usage error, ambiguous selector, stdin conflict, invalid scheme, or DSL syntax error.
pub const EXIT_USAGE: u8 = 2;

/// Structured error surfaced by `hopper-cli` commands with deterministic exit code semantics.
#[derive(Debug, Clone)]
pub struct CliError {
    pub exit_code: u8,
    pub code: &'static str,
    pub message: String,
    pub candidates: Vec<AmbiguousCandidate>,
}

impl CliError {
    #[must_use]
    pub fn failure(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_FAILURE,
            code,
            message: message.into(),
            candidates: Vec::new(),
        }
    }

    #[must_use]
    pub fn usage(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_USAGE,
            code,
            message: message.into(),
            candidates: Vec::new(),
        }
    }

    #[must_use]
    pub fn ambiguous(message: impl Into<String>, candidates: Vec<AmbiguousCandidate>) -> Self {
        Self {
            exit_code: EXIT_USAGE,
            code: "ambiguous_target",
            message: message.into(),
            candidates,
        }
    }

    /// Formats the error as a versioned JSON error envelope (`schema_version: 1`) for AI agents.
    #[must_use]
    pub fn to_json_pretty(&self) -> String {
        #[derive(Serialize)]
        struct ErrorBody<'a> {
            code: &'a str,
            message: &'a str,
            #[serde(skip_serializing_if = "slice_is_empty")]
            candidates: &'a [AmbiguousCandidate],
        }
        fn slice_is_empty(s: &&[AmbiguousCandidate]) -> bool {
            s.is_empty()
        }
        #[derive(Serialize)]
        struct ErrorEnvelope<'a> {
            schema_version: u32,
            error: ErrorBody<'a>,
        }

        let env = ErrorEnvelope {
            schema_version: CLI_JSON_SCHEMA_VERSION,
            error: ErrorBody {
                code: self.code,
                message: &self.message,
                candidates: &self.candidates,
            },
        };
        serde_json::to_string_pretty(&env).unwrap_or_else(|_| {
            format!(
                r#"{{"schema_version":{CLI_JSON_SCHEMA_VERSION},"error":{{"code":"{}","message":"serialization error"}}}}"#,
                self.code
            )
        })
    }

    /// Formats the error cleanly for human terminal readers on `stderr`.
    #[must_use]
    pub fn to_text(&self) -> String {
        if self.candidates.is_empty() {
            format!("error [{}]: {}", self.code, self.message)
        } else {
            let mut out = format!("error [{}]: {}\nCandidates:", self.code, self.message);
            for c in &self.candidates {
                out.push_str(&format!("\n  - {} ({})", c.path, c.id));
            }
            out
        }
    }
}

//! Recursive `{{var}}` and `{{?var}}` template expansion with cycle detection and secret tainting.

use std::fmt;

use zeroize::Zeroize;

use crate::env::{ResolvedEnvironment, ResolvedValue};
use crate::execution::ValidationIssue;

/// Result of expanding a single template string against a [`ResolvedEnvironment`].
#[derive(Clone, PartialEq, Eq)]
pub struct ExpandedText {
    pub value: String,
    pub redacted_value: String,
    pub contains_secret: bool,
}

impl Drop for ExpandedText {
    fn drop(&mut self) {
        if self.contains_secret {
            self.value.zeroize();
        }
    }
}

impl fmt::Debug for ExpandedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpandedText")
            .field("value", &self.redacted_value)
            .field("contains_secret", &self.contains_secret)
            .finish()
    }
}

/// Expands all `{{key}}` (required) and `{{?key}}` (optional) placeholders in `template`.
///
/// Any missing variables, cyclic references, or malformed placeholders are pushed onto `issues`
/// so callers receive a complete validation report rather than stopping at the first error.
#[must_use]
pub fn expand_template(
    template: &str,
    field: &str,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> ExpandedText {
    let mut stack = Vec::new();
    expand_recursive(template, field, env, &mut stack, issues)
}

fn expand_recursive<'a>(
    template: &str,
    field: &str,
    env: &'a ResolvedEnvironment,
    stack: &mut Vec<&'a str>,
    issues: &mut Vec<ValidationIssue>,
) -> ExpandedText {
    let mut output = String::with_capacity(template.len());
    let mut redacted = String::with_capacity(template.len());
    let mut contains_secret = false;
    let mut cursor = template;

    while let Some(open_idx) = cursor.find("{{") {
        output.push_str(&cursor[..open_idx]);
        redacted.push_str(&cursor[..open_idx]);
        let after_open = &cursor[open_idx + 2..];

        let Some(close_idx) = after_open.find("}}") else {
            issues.push(ValidationIssue::MalformedTemplate {
                field: field.to_owned(),
                detail: "unclosed placeholder '{{'".to_owned(),
            });
            return ExpandedText {
                value: output,
                redacted_value: redacted,
                contains_secret,
            };
        };

        let inner = &after_open[..close_idx];
        if inner.contains("{{") {
            issues.push(ValidationIssue::MalformedTemplate {
                field: field.to_owned(),
                detail: "nested or unclosed '{{' before '}}'".to_owned(),
            });
            cursor = &after_open[close_idx + 2..];
            continue;
        }

        let trimmed = inner.trim();
        if trimmed.is_empty() {
            issues.push(ValidationIssue::MalformedTemplate {
                field: field.to_owned(),
                detail: "empty placeholder '{{}}'".to_owned(),
            });
            cursor = &after_open[close_idx + 2..];
            continue;
        }

        let (optional, key) = match trimmed.strip_prefix('?') {
            Some(rest) => (true, rest.trim()),
            None => (false, trimmed),
        };

        if key.is_empty() {
            issues.push(ValidationIssue::MalformedTemplate {
                field: field.to_owned(),
                detail: "empty optional placeholder '{{?}}'".to_owned(),
            });
            cursor = &after_open[close_idx + 2..];
            continue;
        }

        resolve_placeholder(
            key,
            optional,
            field,
            env,
            stack,
            issues,
            &mut output,
            &mut redacted,
            &mut contains_secret,
        );

        cursor = &after_open[close_idx + 2..];
    }

    output.push_str(cursor);
    redacted.push_str(cursor);
    ExpandedText {
        value: output,
        redacted_value: redacted,
        contains_secret,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_placeholder<'a>(
    key: &str,
    optional: bool,
    field: &str,
    env: &'a ResolvedEnvironment,
    stack: &mut Vec<&'a str>,
    issues: &mut Vec<ValidationIssue>,
    output: &mut String,
    redacted: &mut String,
    contains_secret: &mut bool,
) {
    let Some((stored_key, resolved)) = env.get_key_value(key) else {
        if !optional {
            issues.push(ValidationIssue::MissingVariable {
                field: field.to_owned(),
                key: key.to_owned(),
            });
        }
        return;
    };

    match resolved {
        ResolvedValue::Plain(Some(raw)) => {
            if let Some(cycle_start) = stack.iter().position(|&item| item == stored_key) {
                let mut chain: Vec<String> = stack[cycle_start..]
                    .iter()
                    .map(|item| (*item).to_owned())
                    .collect();
                chain.push(stored_key.to_owned());
                issues.push(ValidationIssue::CyclicVariableReference {
                    field: field.to_owned(),
                    chain,
                });
                return;
            }
            stack.push(stored_key);
            let nested = expand_recursive(raw, field, env, stack, issues);
            stack.pop();
            output.push_str(&nested.value);
            redacted.push_str(&nested.redacted_value);
            *contains_secret |= nested.contains_secret;
        }
        ResolvedValue::Secret(Some(secret)) => {
            // Decrypted secrets are treated literally so password characters like `{{`
            // never cause parse errors or leak fragments into validation messages.
            output.push_str(secret.expose());
            redacted.push_str("[REDACTED]");
            *contains_secret = true;
        }
        ResolvedValue::Plain(None) | ResolvedValue::Secret(None) => {
            if !optional {
                issues.push(ValidationIssue::MissingVariable {
                    field: field.to_owned(),
                    key: key.to_owned(),
                });
            }
        }
    }
}

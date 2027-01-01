//! `hopper-cli validate` — strictly read-only workspace integrity linter.

use std::fmt::Write as _;
use std::io::{BufRead, Write};

use hopper_core::{
    Collection, EnvironmentSelection, Folder, VariableSourceLayer, find_broken_test_references,
    find_cross_collection_id_collisions, inspect_request_variables,
};
use hopper_scripting::validate_collection_tests;
use serde::Serialize;

use crate::args::{OutputFormat, ValidateArgs};
use crate::commands::{CommandContext, load_workspace_collections};
use crate::error::{CliError, EXIT_FAILURE, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::resolve_collection;
use crate::vault::{CliVaultStatus, open_workspace_vault};

#[derive(Debug, Serialize)]
struct ValidationEntry {
    kind: &'static str,
    scope: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct ValidateReport {
    workspace: String,
    vault_status: String,
    valid: bool,
    strict: bool,
    collections_checked: usize,
    broken_test_refs: usize,
    errors: Vec<ValidationEntry>,
    warnings: Vec<ValidationEntry>,
    hints: Vec<String>,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &ValidateArgs,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (all_collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;

    let selected: Vec<&Collection> = if let Some(filter) = args.collection.as_deref() {
        vec![resolve_collection(&all_collections, filter)?]
    } else {
        all_collections.iter().collect()
    };

    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut total_broken_refs = 0usize;

    if let CliVaultStatus::Corrupted(ref detail) = vault.status {
        errors.push(ValidationEntry {
            kind: "corrupted_vault",
            scope: "vault.json".to_owned(),
            message: detail.clone(),
        });
    }

    for err in &load_errors {
        errors.push(ValidationEntry {
            kind: "corrupt_collection_file",
            scope: err.path.display().to_string(),
            message: err.error.to_string(),
        });
    }

    for collision in find_cross_collection_id_collisions(&all_collections) {
        let names = collision
            .collections
            .iter()
            .map(|(cid, name)| format!("'{name}' ({cid})"))
            .collect::<Vec<_>>()
            .join(", ");
        errors.push(ValidationEntry {
            kind: "duplicate_id",
            scope: format!("{:?}:{}", collision.kind, collision.id),
            message: format!(
                "duplicate {:?} ID {} appears in multiple collections: {names}",
                collision.kind, collision.id
            ),
        });
    }

    for col in &selected {
        let broken = find_broken_test_references(col);
        total_broken_refs += broken.len();
        for br in &broken {
            let case_part = br
                .case_name
                .as_deref()
                .map(|c| format!(" :: {c}"))
                .unwrap_or_default();
            errors.push(ValidationEntry {
                kind: "broken_test_ref",
                scope: format!("{} / {}{}", col.name(), br.owner_label, case_part),
                message: br.reason.clone(),
            });
        }

        // Static DSL & cycle checks (skip diagnostics that duplicate broken-ref UUID errors).
        for diag in validate_collection_tests(col) {
            let already_covered = broken
                .iter()
                .any(|br| diag.message.contains(&br.target_id.to_string()));
            if !already_covered {
                errors.push(ValidationEntry {
                    kind: "dsl_validation",
                    scope: format!("Collection: {}", col.name()),
                    message: diag.to_string(),
                });
            }
        }

        // Check unresolved required `{{var}}` placeholders in the default environment.
        collect_unresolved_var_warnings(col, &mut warnings);
    }

    let mut hints = Vec::new();
    if total_broken_refs > 0 {
        hints.push(format!(
            "Found {total_broken_refs} broken test reference(s). Run 'hopper-cli tree prune --dry-run' to preview cleanup, or 'hopper-cli tree prune' to remove them."
        ));
    }

    let valid = errors.is_empty() && (!args.strict || warnings.is_empty());
    let report = ValidateReport {
        workspace: ctx.workspace_dir.display().to_string(),
        vault_status: vault.status.as_str().to_owned(),
        valid,
        strict: args.strict,
        collections_checked: selected.len(),
        broken_test_refs: total_broken_refs,
        errors,
        warnings,
        hints,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("validate", &report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text => {
            let text = render_validate_text(&report);
            write!(ctx.stdout, "{text}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Junit => {
            return Err(CliError::usage(
                "unsupported_format",
                "--format junit is only supported for the 'test' command",
            ));
        }
    }

    Ok(if valid { EXIT_OK } else { EXIT_FAILURE })
}

fn collect_unresolved_var_warnings(col: &Collection, warnings: &mut Vec<ValidationEntry>) {
    for req in col.requests() {
        check_request_vars(col, req, &format!("Collection: {}", col.name()), warnings);
    }
    for folder in col.folders() {
        collect_folder_var_warnings(
            col,
            folder,
            &format!("Collection: {}", col.name()),
            warnings,
        );
    }
}

fn collect_folder_var_warnings(
    col: &Collection,
    folder: &Folder,
    prefix: &str,
    warnings: &mut Vec<ValidationEntry>,
) {
    let here = format!("{prefix} / {}", folder.name());
    for req in folder.requests() {
        check_request_vars(col, req, &here, warnings);
    }
    for sub in folder.folders() {
        collect_folder_var_warnings(col, sub, &here, warnings);
    }
}

fn check_request_vars(
    col: &Collection,
    req: &hopper_core::ApiRequest,
    scope_prefix: &str,
    warnings: &mut Vec<ValidationEntry>,
) {
    let vars = inspect_request_variables(col, EnvironmentSelection::Default, req.id());
    for var in vars {
        if !var.optional && matches!(var.source, VariableSourceLayer::Missing) {
            warnings.push(ValidationEntry {
                kind: "unresolved_variable",
                scope: format!("{scope_prefix} / {} ({})", req.name(), req.id()),
                message: format!(
                    "required template variable '{{{{{}}}}}' is not defined in the default environment",
                    var.key
                ),
            });
        }
    }
}

fn render_validate_text(report: &ValidateReport) -> String {
    let mut out = String::new();
    let status = if report.valid { "VALID" } else { "INVALID" };
    let _ = writeln!(
        out,
        "Workspace validation: {status} ({} collection(s), {} error(s), {} warning(s))",
        report.collections_checked,
        report.errors.len(),
        report.warnings.len()
    );

    if !report.errors.is_empty() {
        out.push_str("\nErrors:\n");
        for e in &report.errors {
            let _ = writeln!(out, "  [{}] {} — {}", e.kind, e.scope, e.message);
        }
    }
    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            let _ = writeln!(out, "  [{}] {} — {}", w.kind, w.scope, w.message);
        }
    }
    if !report.hints.is_empty() {
        out.push_str("\nHints:\n");
        for h in &report.hints {
            let _ = writeln!(out, "  -> {h}");
        }
    }
    out
}

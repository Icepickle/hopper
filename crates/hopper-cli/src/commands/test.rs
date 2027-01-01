//! `hopper-cli test` — execute bottom-up declarative test suites with CI-safe exit codes,
//! locked-vault `Inconclusive` handling, multi-environment runs, and JUnit XML reporting.

use std::fmt::Write as _;
use std::io::{BufRead, Write};

use hopper_core::{Collection, EnvironmentSelection, ExecutionContext, TestCaseStatus};
use hopper_http::HyperHttpExecutor;
use hopper_scripting::{ScriptScope, run_test_suite};
use serde::Serialize;

use crate::args::{OutputFormat, TestArgs};
use crate::commands::{CommandContext, load_workspace_collections};
use crate::error::{CliError, EXIT_FAILURE, EXIT_OK};
use crate::output::{
    JsonEnvelope, SuiteExecutionRecord, format_junit_xml, write_output_file_atomically,
};
use crate::selector::{
    resolve_collection, resolve_environment_selection, resolve_folder, resolve_optional_collection,
    resolve_request,
};
use crate::vault::open_workspace_vault;

#[derive(Debug, Serialize)]
struct TestLoadErrorJson {
    path: String,
    error: String,
}

#[derive(Debug, Serialize)]
struct TestSummaryJson {
    workspace: String,
    vault_status: String,
    total_cases: usize,
    passed_cases: usize,
    failed_cases: usize,
    inconclusive_cases: usize,
    total_assertions: usize,
    passed_assertions: usize,
    duration_ms: u64,
    passed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    load_errors: Vec<TestLoadErrorJson>,
    suites: Vec<SuiteExecutionRecord>,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &TestArgs,
) -> Result<u8, CliError> {
    let global_proxy = args.proxy.to_global_proxy_config()?;
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    let is_workspace_wide =
        args.collection.is_none() && args.folder.is_none() && args.request.is_none();

    if !ctx.quiet {
        for err in &load_errors {
            let _ = writeln!(
                ctx.stderr,
                "warning: failed to load '{}': {}",
                err.path.display(),
                err.error
            );
        }
    }

    let targets: Vec<(&Collection, ScriptScope, String)> =
        if args.folder.is_some() || args.request.is_some() {
            let col = resolve_optional_collection(&collections, args.collection.as_deref())?;
            if let Some(folder_sel) = args.folder.as_deref() {
                let fid = resolve_folder(col, folder_sel)?;
                let fname = col
                    .find_folder(fid)
                    .map(|f| f.name().to_owned())
                    .unwrap_or_else(|| fid.to_string());
                vec![(col, ScriptScope::Folder(fid), format!("Folder: {fname}"))]
            } else if let Some(req_sel) = args.request.as_deref() {
                let rid = resolve_request(col, None, req_sel)?;
                let rname = col
                    .find_request(rid)
                    .map(|r| r.name().to_owned())
                    .unwrap_or_else(|| rid.to_string());
                vec![(col, ScriptScope::Request(rid), format!("Request: {rname}"))]
            } else {
                unreachable!()
            }
        } else if let Some(col_sel) = args.collection.as_deref() {
            let col = resolve_collection(&collections, col_sel)?;
            vec![(
                col,
                ScriptScope::Collection,
                format!("Collection: {}", col.name()),
            )]
        } else {
            collections
                .iter()
                .map(|c| {
                    (
                        c,
                        ScriptScope::Collection,
                        format!("Collection: {}", c.name()),
                    )
                })
                .collect()
        };

    // Pre-resolve every target's environment plan BEFORE firing any HTTP requests so an invalid
    // `-e/--env` on a later collection fails fast with exit `2` and zero side effects.
    struct PlannedTarget<'a> {
        collection: &'a Collection,
        scope: ScriptScope,
        scope_label: String,
        env_runs: Vec<(EnvironmentSelection, String)>,
    }
    let mut execution_plan = Vec::with_capacity(targets.len());
    for (collection, scope, scope_label) in targets {
        let env_runs: Vec<(EnvironmentSelection, String)> = if args.all_envs {
            if collection.environments().is_empty() {
                vec![(EnvironmentSelection::BaseOnly, "Base Only".to_owned())]
            } else {
                collection
                    .environments()
                    .iter()
                    .map(|e| (EnvironmentSelection::Named(e.id()), e.name().to_owned()))
                    .collect()
            }
        } else {
            vec![resolve_environment_selection(
                collection,
                args.env.as_deref(),
                args.base_only,
            )?]
        };
        execution_plan.push(PlannedTarget {
            collection,
            scope,
            scope_label,
            env_runs,
        });
    }

    let executor = HyperHttpExecutor::new()
        .map_err(|err| CliError::failure("http_init_failed", err.to_string()))?;

    let mut suites = Vec::new();
    for plan in execution_plan {
        for (selection, env_label) in plan.env_runs {
            // Isolate cookies/OAuth2 cache per (collection, environment) run.
            let exec_ctx = ExecutionContext::with_global_proxy(global_proxy.clone());
            let out = run_test_suite(
                plan.collection,
                plan.scope,
                selection,
                &vault.vault,
                &exec_ctx,
                &executor,
            )
            .await;
            suites.push(SuiteExecutionRecord {
                collection_id: plan.collection.id().to_string(),
                collection_name: plan.collection.name().to_owned(),
                environment: env_label,
                scope: plan.scope_label.clone(),
                report: out.report,
            });
        }
    }

    let total_cases: usize = suites.iter().map(|s| s.report.total_cases).sum();
    let passed_cases: usize = suites.iter().map(|s| s.report.passed_cases).sum();
    let failed_cases: usize = suites.iter().map(|s| s.report.failed_cases).sum();
    let inconclusive_cases: usize = suites.iter().map(|s| s.report.inconclusive_cases).sum();
    let total_assertions: usize = suites.iter().map(|s| s.report.total_assertions).sum();
    let passed_assertions: usize = suites.iter().map(|s| s.report.passed_assertions).sum();
    let duration_ms: u64 = suites.iter().map(|s| s.report.duration_ms).sum();

    let has_blocking_load_errors = is_workspace_wide && !load_errors.is_empty();
    let exit_code = if has_blocking_load_errors {
        EXIT_FAILURE
    } else if total_cases == 0 {
        if args.pass_with_no_tests {
            EXIT_OK
        } else {
            if !ctx.quiet {
                let _ = writeln!(
                    ctx.stderr,
                    "warning: 0 runnable tests matched target scope (pass --pass-with-no-tests to exit 0)"
                );
            }
            EXIT_FAILURE
        }
    } else if failed_cases > 0 || (inconclusive_cases > 0 && !args.allow_inconclusive) {
        EXIT_FAILURE
    } else {
        EXIT_OK
    };

    if let Some(junit_path) = &args.junit_output {
        let xml = format_junit_xml(&suites);
        write_output_file_atomically(junit_path, xml.as_bytes()).await?;
    }

    let summary = TestSummaryJson {
        workspace: ctx.workspace_dir.display().to_string(),
        vault_status: vault.status.as_str().to_owned(),
        total_cases,
        passed_cases,
        failed_cases,
        inconclusive_cases,
        total_assertions,
        passed_assertions,
        duration_ms,
        passed: exit_code == EXIT_OK,
        load_errors: load_errors
            .into_iter()
            .map(|e| TestLoadErrorJson {
                path: e.path.display().to_string(),
                error: e.error.to_string(),
            })
            .collect(),
        suites,
    };

    let rendered = match ctx.format {
        OutputFormat::Text => render_test_text(&summary),
        OutputFormat::Json => {
            let mut s = JsonEnvelope::new("test", &summary).to_json_pretty()?;
            s.push('\n');
            s
        }
        OutputFormat::Junit => format_junit_xml(&summary.suites),
    };

    if let Some(out_path) = &args.output {
        write_output_file_atomically(out_path, rendered.as_bytes()).await?;
    } else {
        write!(ctx.stdout, "{rendered}")
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
    }

    Ok(exit_code)
}

fn render_test_text(summary: &TestSummaryJson) -> String {
    let mut out = String::new();
    for suite in &summary.suites {
        if suite.report.total_cases == 0 {
            continue;
        }
        let _ = writeln!(
            out,
            "Suite: {} [{}] ({} ms)",
            suite.scope, suite.environment, suite.report.duration_ms
        );
        for case in &suite.report.results {
            let badge = match case.effective_status() {
                TestCaseStatus::Passed => "PASS",
                TestCaseStatus::Failed => "FAIL",
                TestCaseStatus::Inconclusive => "INCONCLUSIVE",
            };
            let _ = writeln!(
                out,
                "  [{badge}] {} ({} ms)",
                case.scope_label, case.duration_ms
            );
            if let Some(err) = &case.error {
                let _ = writeln!(out, "         {err}");
            }
            for a in &case.assertions {
                if !a.passed {
                    let _ = writeln!(
                        out,
                        "         - {}: expected {}, got {}",
                        a.label, a.expected, a.actual
                    );
                }
            }
        }
    }

    let _ = writeln!(
        out,
        "\nSummary: {}/{} passed, {} failed, {} inconclusive ({}/{} assertions) in {} ms",
        summary.passed_cases,
        summary.total_cases,
        summary.failed_cases,
        summary.inconclusive_cases,
        summary.passed_assertions,
        summary.total_assertions,
        summary.duration_ms
    );
    out
}

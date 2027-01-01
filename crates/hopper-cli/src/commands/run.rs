//! `hopper-cli run` — execute a single saved request with secret-redacted output.

use std::fmt::Write as _;
use std::io::{BufRead, Write};

use hopper_core::{
    AssertionResult, ExecutionContext, ExecutionOutcome, build_response_preview,
    execute_resolved_plan_with_assertions, resolve_request_plan_with_overrides,
};
use hopper_http::HyperHttpExecutor;
use serde::Serialize;

use crate::args::{OutputFormat, RunArgs};
use crate::commands::{CommandContext, load_workspace_collections};
use crate::error::{CliError, EXIT_FAILURE, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::{
    resolve_environment_selection, resolve_optional_collection, resolve_request,
};
use crate::vault::open_workspace_vault;

#[derive(Debug, Serialize)]
struct RunResultJson {
    collection_id: String,
    collection_name: String,
    request_id: String,
    request_name: String,
    environment: String,
    method: String,
    url: String,
    status: u16,
    protocol: Option<String>,
    elapsed_ms: u64,
    body_bytes: usize,
    headers: Vec<(String, String)>,
    body: String,
    body_truncated: bool,
    assertions: Vec<AssertionResult>,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &RunArgs,
) -> Result<u8, CliError> {
    let global_proxy = args.proxy.to_global_proxy_config()?;
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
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
    let collection = resolve_optional_collection(&collections, args.collection.as_deref())?;
    let request_id = resolve_request(collection, None, &args.request)?;
    let (selection, env_label) = resolve_environment_selection(
        collection,
        args.env_select.env.as_deref(),
        args.env_select.base_only,
    )?;

    let request = collection
        .find_request(request_id)
        .ok_or_else(|| CliError::usage("not_found", "request not found"))?;
    let assertions = request.tests().inline_assertions.clone();
    let request_name = request.name().to_owned();

    let plan = resolve_request_plan_with_overrides(
        collection,
        selection,
        request_id,
        None,
        &vault.vault,
        &global_proxy,
    )
    .await
    .map_err(|err| {
        if err.is_vault_locked() {
            CliError::failure(
                "vault_locked",
                "vault is locked; provide HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key to run requests that require secrets",
            )
        } else {
            CliError::failure("request_resolution_failed", err.to_string())
        }
    })?;

    let executor = HyperHttpExecutor::new()
        .map_err(|err| CliError::failure("http_init_failed", err.to_string()))?;
    let exec_ctx = ExecutionContext::with_global_proxy(global_proxy);
    let (outcome, assertion_results) =
        execute_resolved_plan_with_assertions(plan, &assertions, &exec_ctx, &executor).await;

    match outcome {
        ExecutionOutcome::Success { response, attempt } => {
            let preview = build_response_preview(&response);
            let elapsed_ms = u64::try_from(response.elapsed().as_millis()).unwrap_or(u64::MAX);
            let safe_headers: Vec<(String, String)> = response
                .headers
                .iter()
                .map(|(k, v)| {
                    if hopper_core::is_sensitive_response_header(k) {
                        (k.clone(), "[REDACTED]".to_owned())
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();

            let payload = RunResultJson {
                collection_id: collection.id().to_string(),
                collection_name: collection.name().to_owned(),
                request_id: request_id.to_string(),
                request_name,
                environment: env_label,
                method: attempt.method.as_str().to_owned(),
                url: attempt.sanitized_url,
                status: response.status,
                protocol: response.protocol.clone(),
                elapsed_ms,
                body_bytes: response.body.len(),
                headers: safe_headers,
                body: preview.raw_preview,
                body_truncated: preview.truncated,
                assertions: assertion_results,
            };

            let any_assertion_failed = payload.assertions.iter().any(|a| !a.passed);
            match ctx.format {
                OutputFormat::Json => {
                    let json = JsonEnvelope::new("run", payload).to_json_pretty()?;
                    writeln!(ctx.stdout, "{json}")
                        .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                }
                OutputFormat::Text | OutputFormat::Junit => {
                    let text = render_run_text(&payload, args.include_headers);
                    write!(ctx.stdout, "{text}")
                        .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                }
            }
            Ok(if any_assertion_failed {
                EXIT_FAILURE
            } else {
                EXIT_OK
            })
        }
        ExecutionOutcome::ValidationFailed(issues) => Err(CliError::failure(
            "validation_failed",
            format!(
                "request validation failed ({} issue(s)): {}",
                issues.len(),
                issues
                    .iter()
                    .map(|i| format!("{i:?}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        )),
        ExecutionOutcome::HttpFailed { error, .. } => {
            Err(CliError::failure("http_error", error.to_string()))
        }
        ExecutionOutcome::Error(msg) => Err(CliError::failure("execution_error", msg)),
    }
}

fn render_run_text(res: &RunResultJson, include_headers: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} {} -> HTTP {} ({} ms, {} bytes) [env: {}]",
        res.method, res.url, res.status, res.elapsed_ms, res.body_bytes, res.environment
    );
    if include_headers {
        for (k, v) in &res.headers {
            let _ = writeln!(out, "{k}: {v}");
        }
        out.push('\n');
    }
    if !res.body.is_empty() {
        out.push_str(&res.body);
        if !res.body.ends_with('\n') {
            out.push('\n');
        }
        if res.body_truncated {
            out.push_str("... (body truncated)\n");
        }
    }
    if !res.assertions.is_empty() {
        let passed = res.assertions.iter().filter(|a| a.passed).count();
        let _ = writeln!(
            out,
            "\nAssertions: {passed}/{} passed",
            res.assertions.len()
        );
        for a in &res.assertions {
            let tag = if a.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(
                out,
                "  [{tag}] {}: expected {}, got {}",
                a.label, a.expected, a.actual
            );
        }
    }
    out
}

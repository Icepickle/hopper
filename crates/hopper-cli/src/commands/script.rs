//! `hopper-cli script get | set | check | format` and embedded `hopper-cli dsl-help`.

use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::path::Path;

use hopper_core::{Collection, CollectionStore, TestSuite, find_broken_test_references};
use hopper_scripting::{ScriptScope, compile_script, format_suite, validate_collection_tests};
use hopper_storage::LocalCollectionStore;
use serde::Serialize;

use crate::args::{OutputFormat, ScriptAction, ScriptCommandArgs, ScriptScopeArgs};
use crate::commands::{CommandContext, load_workspace_collections, warn_load_errors};
use crate::error::{CliError, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::{resolve_folder, resolve_optional_collection, resolve_request};
use crate::vault::open_workspace_vault;

const DSL_QUICK_REFERENCE: &str = r#"Hopper Declarative Test DSL — Quick Reference (v1)

SCOPING RULES (Downward-Only):
  - Tests may only reference Requests and `define` cases at their own scope or below.
  - Friendly names resolve via: UUID -> `./Name` (root) -> `Folder/Name` -> unique short name.
  - Request scope: supports top-level `expect { ... }`, `extract(...) { ... }`, `define`, `when`.
  - Folder & Collection scopes: support `define <name>(ctx) ... end` and top-level `when <case>`.
  - Dormant `define` helpers are NOT executed unless invoked by a top-level `when` entrypoint.

ASSERTIONS (`expect { ... }`):
  code:        200 | 200..299
  contentType: 'json' | == 'application/json' | startsWith 'text/' | matches '^application/'
  size:        < 64KB | <= 1MB | > 0B | { min: 2, max: 65536 }
  duration:    < 500ms | <= 2s
  headers:     ['X-Request-Id', 'X-Env=prod', X-Trace: matches '^tr-[0-9]+$']
  json:        { '$.id': notNull, '$.status': 'ok', '$.count': >= 1, '$.err': null }
  xml:         { '/order/item[1]/@sku': 'SKU-1' }   # 1-based XPath indexing!

EXTRACTION & SECRET TAINTING:
  extract(json)   { id: '$.id', secret token: '$.token' } [as alias]
  extract(xml)    { sku: '/order/item[1]/@sku' }          [as alias]
  extract(header) { req_id: 'X-Request-Id' }              [as alias]
  (Sensitive headers like Authorization / Set-Cookie are automatically secret-tainted.)

MULTI-STEP WORKFLOWS:
  define create_order(ctx)
    use 'Create Order' with { region: '{{region}}', item: ctx.item }
    expect { code: 200..299, contentType: 'json' }
    return extract(json) { order_id: '$.id', secret api_token: '$.token' }
  end

  define checkout_flow(ctx)
    when create_order with { item: 'widget' } as created
    use 'Get Order' with { id: ctx.created.order_id, token: ctx.created.api_token }
    expect { code: 200, json: { '$.id': ctx.created.order_id } }
  end

  when checkout_flow

CLI USAGE:
  hopper-cli script get -c "Shop API" -f "Orders"
  hopper-cli script set -c "Shop API" -f "Orders" --stdin < flow.hopper
  hopper-cli script check -c "Shop API" -f "Orders" --file flow.hopper
  hopper-cli script format -c "Shop API" -f "Orders" --write
"#;

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &ScriptCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        ScriptAction::Get { scope } => execute_get(ctx, scope).await,
        ScriptAction::Set { scope, file, stdin } => {
            execute_set(ctx, scope, file.as_deref(), *stdin).await
        }
        ScriptAction::Check { scope, file, stdin } => {
            execute_check(ctx, scope, file.as_deref(), *stdin).await
        }
        ScriptAction::Format {
            scope,
            file,
            stdin,
            write,
        } => execute_format(ctx, scope, file.as_deref(), *stdin, *write).await,
    }
}

pub fn execute_dsl_help<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
) -> Result<u8, CliError> {
    #[derive(Serialize)]
    struct DslHelpJson {
        version: u32,
        reference: &'static str,
    }
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(
                "dsl-help",
                DslHelpJson {
                    version: 1,
                    reference: DSL_QUICK_REFERENCE,
                },
            )
            .to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            write!(ctx.stdout, "{DSL_QUICK_REFERENCE}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(EXIT_OK)
}

async fn execute_get<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    scope_args: &ScriptScopeArgs,
) -> Result<u8, CliError> {
    let _vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let (col, scope, scope_label) = resolve_script_scope(&collections, scope_args)?;
    let suite = suite_for_scope(col, scope)?;
    let formatted = format_suite(col, scope, suite);

    #[derive(Serialize)]
    struct ScriptGetJson {
        collection_id: String,
        scope: String,
        script: String,
    }
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(
                "script.get",
                ScriptGetJson {
                    collection_id: col.id().to_string(),
                    scope: scope_label,
                    script: formatted,
                },
            )
            .to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            write!(ctx.stdout, "{formatted}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            if !formatted.is_empty() && !formatted.ends_with('\n') {
                writeln!(ctx.stdout)
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
        }
    }
    Ok(EXIT_OK)
}

async fn execute_set<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    scope_args: &ScriptScopeArgs,
    file: Option<&Path>,
    from_stdin: bool,
) -> Result<u8, CliError> {
    let vault = open_workspace_vault(
        ctx.workspace_dir,
        ctx.vault_key,
        from_stdin,
        ctx.stdin,
        false,
    )
    .await?;
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before saving scripts",
        ));
    }

    let source = read_script_source(file, from_stdin, ctx.stdin).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let (col_ref, scope, scope_label) = resolve_script_scope(&collections, scope_args)?;

    let compiled = compile_script(col_ref, scope, &source).map_err(diagnostics_to_usage_error)?;

    // Scoped delta guard: block edits that newly break upward parent references (e.g., renaming
    // or deleting a `define` helper referenced by a parent Folder), without letting unrelated
    // pre-existing broken references freeze healthy edits.
    let before_broken = broken_ref_keys(col_ref);
    let mut candidate = col_ref.clone();
    set_suite_for_scope(&mut candidate, scope, compiled.clone())?;
    let newly_broken: Vec<String> = find_broken_test_references(&candidate)
        .into_iter()
        .filter(|br| !before_broken.contains(&broken_key(br)))
        .map(|br| {
            let case_part = br
                .case_name
                .as_deref()
                .map(|c| format!(" :: {c}"))
                .unwrap_or_default();
            format!("{}{}: {}", br.owner_label, case_part, br.reason)
        })
        .collect();
    if !newly_broken.is_empty() {
        return Err(CliError::failure(
            "would_break_parent_tests",
            format!(
                "saving script would break {} parent test reference(s): {}",
                newly_broken.len(),
                newly_broken.join("; ")
            ),
        ));
    }

    candidate.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&candidate)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    #[derive(Serialize)]
    struct ScriptSetJson {
        collection_id: String,
        scope: String,
        cases: usize,
        entrypoints: usize,
        inline_assertions: usize,
    }
    let payload = ScriptSetJson {
        collection_id: candidate.id().to_string(),
        scope: scope_label.clone(),
        cases: compiled.cases.len(),
        entrypoints: compiled.entrypoints.len(),
        inline_assertions: compiled.inline_assertions.len(),
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("script.set", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Saved script on {} ({} case(s), {} entrypoint(s), {} inline assertion(s)).",
                scope_label, payload.cases, payload.entrypoints, payload.inline_assertions
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(EXIT_OK)
}

async fn execute_check<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    scope_args: &ScriptScopeArgs,
    file: Option<&Path>,
    from_stdin: bool,
) -> Result<u8, CliError> {
    let _vault = open_workspace_vault(
        ctx.workspace_dir,
        ctx.vault_key,
        from_stdin,
        ctx.stdin,
        true,
    )
    .await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let (col, scope, scope_label) = resolve_script_scope(&collections, scope_args)?;

    if file.is_some() || from_stdin {
        let source = read_script_source(file, from_stdin, ctx.stdin).await?;
        let compiled = compile_script(col, scope, &source).map_err(diagnostics_to_usage_error)?;
        let before_broken = broken_ref_keys(col);
        let mut candidate = col.clone();
        set_suite_for_scope(&mut candidate, scope, compiled)?;
        let newly_broken: Vec<String> = find_broken_test_references(&candidate)
            .into_iter()
            .filter(|br| !before_broken.contains(&broken_key(br)))
            .map(|br| format!("{}: {}", br.owner_label, br.reason))
            .collect();
        if !newly_broken.is_empty() {
            return Err(CliError::failure(
                "would_break_parent_tests",
                format!(
                    "script would break {} parent test reference(s): {}",
                    newly_broken.len(),
                    newly_broken.join("; ")
                ),
            ));
        }
    } else {
        let diags = validate_collection_tests(col);
        if !diags.is_empty() {
            return Err(CliError::failure(
                "dsl_validation_failed",
                diags
                    .into_iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
            ));
        }
    }

    #[derive(Serialize)]
    struct ScriptCheckJson {
        collection_id: String,
        scope: String,
        valid: bool,
    }
    let payload = ScriptCheckJson {
        collection_id: col.id().to_string(),
        scope: scope_label.clone(),
        valid: true,
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("script.check", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(ctx.stdout, "Script valid for {scope_label}.")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(EXIT_OK)
}

async fn execute_format<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    scope_args: &ScriptScopeArgs,
    file: Option<&Path>,
    from_stdin: bool,
    write_back: bool,
) -> Result<u8, CliError> {
    let vault = open_workspace_vault(
        ctx.workspace_dir,
        ctx.vault_key,
        from_stdin,
        ctx.stdin,
        !write_back,
    )
    .await?;
    if write_back && !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before writing formatted scripts",
        ));
    }

    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let (col, scope, scope_label) = resolve_script_scope(&collections, scope_args)?;

    let (suite, formatted) = if file.is_some() || from_stdin {
        let source = read_script_source(file, from_stdin, ctx.stdin).await?;
        let compiled = compile_script(col, scope, &source).map_err(diagnostics_to_usage_error)?;
        let text = format_suite(col, scope, &compiled);
        (compiled, text)
    } else {
        let stored = suite_for_scope(col, scope)?.clone();
        let text = format_suite(col, scope, &stored);
        (stored, text)
    };

    if write_back {
        let mut updated = col.clone();
        set_suite_for_scope(&mut updated, scope, suite)?;
        updated.bump_revision();
        LocalCollectionStore::new(ctx.workspace_dir)
            .save(&updated)
            .await
            .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
    }

    #[derive(Serialize)]
    struct ScriptFormatJson {
        collection_id: String,
        scope: String,
        written: bool,
        script: String,
    }
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(
                "script.format",
                ScriptFormatJson {
                    collection_id: col.id().to_string(),
                    scope: scope_label,
                    written: write_back,
                    script: formatted,
                },
            )
            .to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            write!(ctx.stdout, "{formatted}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            if !formatted.is_empty() && !formatted.ends_with('\n') {
                writeln!(ctx.stdout)
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
        }
    }
    Ok(EXIT_OK)
}

fn resolve_script_scope<'a>(
    collections: &'a [Collection],
    args: &ScriptScopeArgs,
) -> Result<(&'a Collection, ScriptScope, String), CliError> {
    let col = resolve_optional_collection(collections, args.collection.as_deref())?;
    if let Some(f_sel) = args.folder.as_deref() {
        let fid = resolve_folder(col, f_sel)?;
        let fname = col
            .find_folder(fid)
            .map(|f| f.name().to_owned())
            .unwrap_or_else(|| fid.to_string());
        Ok((col, ScriptScope::Folder(fid), format!("Folder: {fname}")))
    } else if let Some(r_sel) = args.request.as_deref() {
        let rid = resolve_request(col, None, r_sel)?;
        let rname = col
            .find_request(rid)
            .map(|r| r.name().to_owned())
            .unwrap_or_else(|| rid.to_string());
        Ok((col, ScriptScope::Request(rid), format!("Request: {rname}")))
    } else {
        Ok((
            col,
            ScriptScope::Collection,
            format!("Collection: {}", col.name()),
        ))
    }
}

fn suite_for_scope(col: &Collection, scope: ScriptScope) -> Result<&TestSuite, CliError> {
    match scope {
        ScriptScope::Collection => Ok(col.tests()),
        ScriptScope::Folder(fid) => col
            .find_folder(fid)
            .map(|f| f.tests())
            .ok_or_else(|| CliError::usage("not_found", "folder not found")),
        ScriptScope::Request(rid) => col
            .find_request(rid)
            .map(|r| r.tests())
            .ok_or_else(|| CliError::usage("not_found", "request not found")),
    }
}

fn set_suite_for_scope(
    col: &mut Collection,
    scope: ScriptScope,
    suite: TestSuite,
) -> Result<(), CliError> {
    match scope {
        ScriptScope::Collection => {
            col.set_tests(suite);
            Ok(())
        }
        ScriptScope::Folder(fid) => {
            col.find_folder_mut(fid)
                .ok_or_else(|| CliError::usage("not_found", "folder not found"))?
                .set_tests(suite);
            Ok(())
        }
        ScriptScope::Request(rid) => {
            col.find_request_mut(rid)
                .ok_or_else(|| CliError::usage("not_found", "request not found"))?
                .set_tests(suite);
            Ok(())
        }
    }
}

async fn read_script_source<R: BufRead>(
    file: Option<&Path>,
    from_stdin: bool,
    stdin_reader: &mut R,
) -> Result<String, CliError> {
    if from_stdin {
        let mut buf = String::new();
        stdin_reader
            .read_to_string(&mut buf)
            .map_err(|err| CliError::failure("io_error", format!("failed reading stdin: {err}")))?;
        return Ok(buf);
    }
    if let Some(path) = file {
        return tokio::fs::read_to_string(path).await.map_err(|err| {
            CliError::failure(
                "io_error",
                format!("failed reading script file '{}': {err}", path.display()),
            )
        });
    }
    Err(CliError::usage(
        "missing_source",
        "specify either --file <path> or --stdin",
    ))
}

fn diagnostics_to_usage_error(diags: Vec<hopper_scripting::ScriptDiagnostic>) -> CliError {
    let msg = diags
        .into_iter()
        .map(|d| d.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    CliError::usage("dsl_syntax_error", msg)
}

fn broken_key(
    br: &hopper_core::BrokenTestRef,
) -> (
    hopper_core::TreeScope,
    Option<hopper_core::TestCaseId>,
    hopper_core::BrokenRefKind,
    String,
) {
    (
        br.owner_scope,
        br.case_id,
        br.kind,
        br.target_id.to_string(),
    )
}

fn broken_ref_keys(
    col: &Collection,
) -> HashSet<(
    hopper_core::TreeScope,
    Option<hopper_core::TestCaseId>,
    hopper_core::BrokenRefKind,
    String,
)> {
    find_broken_test_references(col)
        .iter()
        .map(broken_key)
        .collect()
}

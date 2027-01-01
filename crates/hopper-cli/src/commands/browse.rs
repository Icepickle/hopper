//! `hopper-cli browse` — inspect workspace collections, folders, requests, UUIDs, environments,
//! runnable test counts, and health warnings.

use std::fmt::Write as _;
use std::io::{BufRead, Write};

use hopper_core::{
    Collection, Folder, find_broken_test_references, find_cross_collection_id_collisions,
};
use serde::Serialize;

use crate::args::{BrowseArgs, OutputFormat};
use crate::commands::{
    CommandContext, count_collection_runnable_tests, count_folder_runnable_tests,
    count_request_runnable_tests, load_workspace_collections,
};
use crate::error::{CliError, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::resolve_collection;
use crate::vault::{CliVaultStatus, open_workspace_vault};

#[derive(Debug, Serialize)]
struct BrowseReport {
    workspace: String,
    vault_status: String,
    collections: Vec<BrowseCollection>,
    load_errors: Vec<BrowseLoadError>,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BrowseLoadError {
    path: String,
    error: String,
}

#[derive(Debug, Serialize)]
struct BrowseEnvironment {
    id: String,
    name: String,
    is_default: bool,
}

#[derive(Debug, Serialize)]
struct BrowseCollection {
    id: String,
    name: String,
    environments: Vec<BrowseEnvironment>,
    runnable_tests: usize,
    broken_test_refs: usize,
    folders: Vec<BrowseFolder>,
    requests: Vec<BrowseRequest>,
}

#[derive(Debug, Serialize)]
struct BrowseFolder {
    id: String,
    name: String,
    runnable_tests: usize,
    folders: Vec<BrowseFolder>,
    requests: Vec<BrowseRequest>,
}

#[derive(Debug, Serialize)]
struct BrowseRequest {
    id: String,
    name: String,
    method: String,
    url: String,
    inline_assertions: usize,
    entrypoints: usize,
    runnable_tests: usize,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &BrowseArgs,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (all_collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;

    let selected: Vec<&Collection> = if let Some(filter) = args.collection.as_deref() {
        vec![resolve_collection(&all_collections, filter)?]
    } else {
        all_collections.iter().collect()
    };

    let mut warnings = Vec::new();
    if let CliVaultStatus::Corrupted(ref detail) = vault.status {
        warnings.push(detail.clone());
    }
    for err in &load_errors {
        warnings.push(format!(
            "Failed to load '{}': {}",
            err.path.display(),
            err.error
        ));
    }
    for collision in find_cross_collection_id_collisions(&all_collections) {
        let names = collision
            .collections
            .iter()
            .map(|(cid, name)| format!("'{name}' ({cid})"))
            .collect::<Vec<_>>()
            .join(", ");
        warnings.push(format!(
            "Duplicate {:?} ID {} appears in multiple collections: {names}",
            collision.kind, collision.id
        ));
    }

    let mut browse_collections = Vec::with_capacity(selected.len());
    for col in selected {
        let broken_refs = find_broken_test_references(col);
        if !broken_refs.is_empty() {
            warnings.push(format!(
                "Collection '{}' ({}) has {} broken test reference(s)",
                col.name(),
                col.id(),
                broken_refs.len()
            ));
        }

        let default_env_id = col.default_environment_id();
        let environments = col
            .environments()
            .iter()
            .map(|e| BrowseEnvironment {
                id: e.id().to_string(),
                name: e.name().to_owned(),
                is_default: default_env_id == Some(e.id()),
            })
            .collect();

        browse_collections.push(BrowseCollection {
            id: col.id().to_string(),
            name: col.name().to_owned(),
            environments,
            runnable_tests: count_collection_runnable_tests(col),
            broken_test_refs: broken_refs.len(),
            folders: col.folders().iter().map(build_browse_folder).collect(),
            requests: col.requests().iter().map(build_browse_request).collect(),
        });
    }

    let report = BrowseReport {
        workspace: ctx.workspace_dir.display().to_string(),
        vault_status: vault.status.as_str().to_owned(),
        collections: browse_collections,
        load_errors: load_errors
            .into_iter()
            .map(|e| BrowseLoadError {
                path: e.path.display().to_string(),
                error: e.error.to_string(),
            })
            .collect(),
        warnings,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("browse", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text => {
            let text = render_browse_text(&report);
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

    Ok(EXIT_OK)
}

fn build_browse_folder(folder: &Folder) -> BrowseFolder {
    BrowseFolder {
        id: folder.id().to_string(),
        name: folder.name().to_owned(),
        runnable_tests: count_folder_runnable_tests(folder),
        folders: folder.folders().iter().map(build_browse_folder).collect(),
        requests: folder.requests().iter().map(build_browse_request).collect(),
    }
}

fn build_browse_request(req: &hopper_core::ApiRequest) -> BrowseRequest {
    BrowseRequest {
        id: req.id().to_string(),
        name: req.name().to_owned(),
        method: req.method().as_str().to_owned(),
        url: req.url().to_owned(),
        inline_assertions: req.tests().inline_assertions.len(),
        entrypoints: req.tests().entrypoints.len(),
        runnable_tests: count_request_runnable_tests(req),
    }
}

fn render_browse_text(report: &BrowseReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Workspace: {} (vault: {})",
        report.workspace, report.vault_status
    );

    if report.collections.is_empty() {
        out.push_str("  (no collections found)\n");
    }

    for col in &report.collections {
        let mut meta = Vec::new();
        if col.runnable_tests > 0 {
            meta.push(format!("{} test(s)", col.runnable_tests));
        }
        if col.broken_test_refs > 0 {
            meta.push(format!("! {} broken ref(s)", col.broken_test_refs));
        }
        let meta_suffix = if meta.is_empty() {
            String::new()
        } else {
            format!(" [{}]", meta.join(", "))
        };
        let _ = writeln!(
            out,
            "\nCollection: {} ({}){}",
            col.name, col.id, meta_suffix
        );

        if !col.environments.is_empty() {
            let env_list = col
                .environments
                .iter()
                .map(|e| {
                    if e.is_default {
                        format!("{}* ({})", e.name, e.id)
                    } else {
                        format!("{} ({})", e.name, e.id)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "  Envs: {env_list}");
        }

        for folder in &col.folders {
            render_folder_text(&mut out, folder, 1);
        }
        for req in &col.requests {
            render_request_text(&mut out, req, 1);
        }
    }

    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            let _ = writeln!(out, "  ! {w}");
        }
    }

    out
}

fn render_folder_text(out: &mut String, folder: &BrowseFolder, depth: usize) {
    let indent = "  ".repeat(depth);
    let test_badge = if folder.runnable_tests > 0 {
        format!(" [{} test(s)]", folder.runnable_tests)
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{indent}Folder: {} ({}){}",
        folder.name, folder.id, test_badge
    );
    for sub in &folder.folders {
        render_folder_text(out, sub, depth + 1);
    }
    for req in &folder.requests {
        render_request_text(out, req, depth + 1);
    }
}

fn render_request_text(out: &mut String, req: &BrowseRequest, depth: usize) {
    let indent = "  ".repeat(depth);
    let test_badge = if req.runnable_tests > 0 {
        format!(" [{} test(s)]", req.runnable_tests)
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "{indent}[{}] {} ({}) -> {}{}",
        req.method, req.name, req.id, req.url, test_badge
    );
}

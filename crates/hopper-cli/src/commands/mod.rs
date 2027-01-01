//! Subcommand implementations for `hopper-cli`.

pub mod browse;
pub mod crud;
pub mod env;
pub mod import_export;
pub mod run;
pub mod script;
pub mod test;
pub mod tree;
pub mod validate;
pub mod vault_cmd;

use std::io::{BufRead, Write};
use std::path::Path;

use hopper_core::{Collection, Folder};
use hopper_storage::{CollectionLoadError, LocalCollectionStore};
use serde::Serialize;

use crate::args::{OutputFormat, VaultKeyArgs};
use crate::error::CliError;
use crate::output::JsonEnvelope;
use crate::vault::WorkspaceVault;

/// Shared execution context passed to every `hopper-cli` subcommand.
pub struct CommandContext<'a, R: BufRead, W: Write, E: Write> {
    pub workspace_dir: &'a Path,
    pub format: OutputFormat,
    pub quiet: bool,
    pub vault_key: &'a VaultKeyArgs,
    pub stdin: &'a mut R,
    pub stdout: &'a mut W,
    pub stderr: &'a mut E,
}

/// Prints non-fatal per-file load warnings to `stderr` unless `--quiet` is active.
pub fn warn_load_errors<W: Write>(
    load_errors: &[CollectionLoadError],
    quiet: bool,
    stderr: &mut W,
) {
    if quiet {
        return;
    }
    for err in load_errors {
        let _ = writeln!(
            stderr,
            "warning: failed to load '{}': {}",
            err.path.display(),
            err.error
        );
    }
}

/// Loads all valid collections and per-file load errors from `workspace_dir` using
/// `LocalCollectionStore::list_resilient()`.
pub async fn load_workspace_collections(
    workspace_dir: &Path,
) -> Result<(Vec<Collection>, Vec<CollectionLoadError>), CliError> {
    let store = LocalCollectionStore::new(workspace_dir);
    store.list_resilient().await.map_err(|err| {
        CliError::failure(
            "workspace_io_error",
            format!(
                "failed reading workspace '{}': {err}",
                workspace_dir.display()
            ),
        )
    })
}

/// Guards mutating commands against a locked read-only or corrupted workspace vault.
pub fn require_writable_vault(vault: &WorkspaceVault, action: &str) -> Result<(), CliError> {
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            format!(
                "workspace vault is locked read-only; unlock the vault before {action} (supply HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key)"
            ),
        ));
    }
    Ok(())
}

/// Emits a structured JSON envelope (`--format json`) or a single human-readable line (`text`).
pub fn emit_result<R: BufRead, W: Write, E: Write, T: Serialize>(
    ctx: &mut CommandContext<'_, R, W, E>,
    command: &'static str,
    data: &T,
    text_line: &str,
) -> Result<(), CliError> {
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new(command, data).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(ctx.stdout, "{text_line}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(())
}

/// Counts runnable tests (inline request assertions/extractions + top-level `when` entrypoints,
/// excluding dormant `define` helpers) across a collection.
#[must_use]
pub fn count_collection_runnable_tests(col: &Collection) -> usize {
    let mut total = col.tests().entrypoints.len();
    for req in col.requests() {
        total += count_request_runnable_tests(req);
    }
    for folder in col.folders() {
        total += count_folder_runnable_tests(folder);
    }
    total
}

/// Counts runnable tests inside `folder` and its descendants.
#[must_use]
pub fn count_folder_runnable_tests(folder: &Folder) -> usize {
    let mut total = folder.tests().entrypoints.len();
    for req in folder.requests() {
        total += count_request_runnable_tests(req);
    }
    for sub in folder.folders() {
        total += count_folder_runnable_tests(sub);
    }
    total
}

/// Counts runnable tests on a single request (1 if it has inline assertions/extractions +
/// its top-level `when` entrypoints).
#[must_use]
pub fn count_request_runnable_tests(req: &hopper_core::ApiRequest) -> usize {
    let inline = usize::from(
        !req.tests().inline_assertions.is_empty() || !req.tests().inline_extractions.is_empty(),
    );
    inline + req.tests().entrypoints.len()
}

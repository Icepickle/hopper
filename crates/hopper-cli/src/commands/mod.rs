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

use crate::args::{OutputFormat, VaultKeyArgs};
use crate::error::CliError;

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

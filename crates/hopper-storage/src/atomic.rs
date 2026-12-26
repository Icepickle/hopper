//! Shared cross-platform atomic file persistence helper.

use std::io::Write;
use std::path::{Path, PathBuf};

use hopper_core::StoreError;
use tempfile::NamedTempFile;

/// Ensures `parent_dir` exists and atomically writes `payload` to `target_path`
/// via a temporary file in `parent_dir`, `sync_all`, and `persist`.
pub(crate) async fn write_file_atomically(
    parent_dir: &Path,
    target_path: PathBuf,
    payload: Vec<u8>,
) -> Result<(), StoreError> {
    tokio::fs::create_dir_all(parent_dir)
        .await
        .map_err(|err| StoreError::Io(err.to_string()))?;

    let dir = parent_dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), StoreError> {
        let mut temp_file =
            NamedTempFile::new_in(&dir).map_err(|err| StoreError::Io(err.to_string()))?;
        temp_file
            .write_all(&payload)
            .map_err(|err| StoreError::Io(err.to_string()))?;
        temp_file
            .as_file()
            .sync_all()
            .map_err(|err| StoreError::Io(err.to_string()))?;
        temp_file
            .persist(&target_path)
            .map_err(|err| StoreError::Io(err.error.to_string()))?;
        Ok(())
    })
    .await
    .map_err(|err| StoreError::Backend(format!("blocking write task failed: {err}")))?
}

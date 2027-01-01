//! Stateless runtime master-key resolution (zero `argv` secrets, `Zeroizing<String>` handling)
//! and workspace vault opening for `hopper-cli`.

use std::io::{BufRead, IsTerminal};
use std::path::Path;

use hopper_core::{SecretVault, StoreError, VaultHeaderStore};
use hopper_secrets::MasterKeyVault;
use hopper_storage::LocalVaultHeaderStore;
use zeroize::Zeroizing;

use crate::args::VaultKeyArgs;
use crate::error::CliError;

/// Observed vault state for the current CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliVaultStatus {
    /// No `vault.json` exists in the workspace directory.
    NoVault,
    /// `vault.json` exists and no master key was supplied (read/public execution allowed; writes blocked).
    LockedReadOnly,
    /// `vault.json` exists and was verified & unlocked in memory for this invocation.
    Unlocked,
    /// `vault.json` exists on disk but could not be loaded/parsed cleanly.
    Corrupted(String),
}

impl CliVaultStatus {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NoVault => "no_vault",
            Self::LockedReadOnly => "locked_read_only",
            Self::Unlocked => "unlocked",
            Self::Corrupted(_) => "corrupted",
        }
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        matches!(self, Self::NoVault | Self::Unlocked)
    }
}

/// Active vault handle and observed status for a single CLI invocation.
pub struct WorkspaceVault {
    pub vault: MasterKeyVault,
    pub status: CliVaultStatus,
}

/// Resolves an optional master key strictly into zeroizing memory from approved non-`argv` sources.
///
/// Precedence:
/// 1. `--master-key-stdin` (fails fast if empty; rejected if `stdin_already_used` is `true`).
/// 2. `--master-key-file <path>` (fails fast if empty or unreadable).
/// 3. `--ask-master-key` (hidden TTY prompt via `rpassword`; fails if stdin is not a TTY or empty).
/// 4. `HOPPER_MASTER_KEY` env var (empty `""` is treated as **unset** for GitHub Actions fork PRs).
pub fn resolve_master_key<R: BufRead>(
    args: &VaultKeyArgs,
    stdin_already_used: bool,
    stdin_reader: &mut R,
) -> Result<Option<Zeroizing<String>>, CliError> {
    if args.master_key_stdin {
        if stdin_already_used {
            return Err(CliError::usage(
                "stdin_conflict",
                "--master-key-stdin cannot be combined with another stdin input (such as `import -`); supply HOPPER_MASTER_KEY or --master-key-file instead",
            ));
        }
        let mut line = Zeroizing::new(String::new());
        stdin_reader.read_line(&mut line).map_err(|err| {
            CliError::failure(
                "io_error",
                format!("failed reading master key from stdin: {err}"),
            )
        })?;
        let trimmed = trim_line_endings(line);
        if trimmed.is_empty() {
            return Err(CliError::failure(
                "empty_master_key",
                "master key read from --master-key-stdin was empty",
            ));
        }
        return Ok(Some(trimmed));
    }

    if let Some(path) = &args.master_key_file {
        let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|err| {
            CliError::failure(
                "io_error",
                format!("failed reading master key file '{}': {err}", path.display()),
            )
        })?);
        let first_line = raw.lines().next().unwrap_or("");
        let trimmed = Zeroizing::new(first_line.trim_end_matches(['\r', '\n']).to_owned());
        if trimmed.is_empty() {
            return Err(CliError::failure(
                "empty_master_key",
                format!("master key file '{}' was empty", path.display()),
            ));
        }
        return Ok(Some(trimmed));
    }

    if args.ask_master_key {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::usage(
                "not_a_tty",
                "--ask-master-key requires an interactive TTY; use HOPPER_MASTER_KEY, --master-key-stdin, or --master-key-file instead",
            ));
        }
        let prompted = Zeroizing::new(rpassword::prompt_password("Hopper master key: ").map_err(
            |err| {
                CliError::failure(
                    "io_error",
                    format!("failed reading master key from TTY: {err}"),
                )
            },
        )?);
        if prompted.is_empty() {
            return Err(CliError::failure(
                "empty_master_key",
                "master key prompt was empty",
            ));
        }
        return Ok(Some(prompted));
    }

    // Fallback: `HOPPER_MASTER_KEY` environment variable (empty string "" treated as unset for
    // external fork PRs in GitHub Actions per ADR-0008 §3).
    if let Ok(raw_env) = std::env::var("HOPPER_MASTER_KEY") {
        let key = Zeroizing::new(raw_env);
        if !key.is_empty() {
            return Ok(Some(key));
        }
    }

    Ok(None)
}

fn trim_line_endings(mut s: Zeroizing<String>) -> Zeroizing<String> {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}

/// Loads `vault.json` (if present) and unlocks the in-memory [`MasterKeyVault`] when a master key
/// was supplied. Fails fast if a non-empty master key is incorrect.
///
/// When `allow_corrupted` is `true` (used by `browse` and `validate`), a malformed `vault.json`
/// is returned as [`CliVaultStatus::Corrupted`] instead of aborting so diagnostics can report it.
pub async fn open_workspace_vault<R: BufRead>(
    workspace_dir: &Path,
    key_args: &VaultKeyArgs,
    stdin_already_used: bool,
    stdin_reader: &mut R,
    allow_corrupted: bool,
) -> Result<WorkspaceVault, CliError> {
    let key = resolve_master_key(key_args, stdin_already_used, stdin_reader)?;
    let store = LocalVaultHeaderStore::new(workspace_dir);
    let vault = MasterKeyVault::new();

    match store.load_header().await {
        Ok(None) => Ok(WorkspaceVault {
            vault,
            status: CliVaultStatus::NoVault,
        }),
        Ok(Some(header)) => {
            if let Some(master_key) = key {
                vault
                    .unlock(&header, &master_key)
                    .await
                    .map_err(|err| CliError::failure("vault_unlock_failed", err.to_string()))?;
                Ok(WorkspaceVault {
                    vault,
                    status: CliVaultStatus::Unlocked,
                })
            } else {
                Ok(WorkspaceVault {
                    vault,
                    status: CliVaultStatus::LockedReadOnly,
                })
            }
        }
        Err(err) => {
            let msg = format_vault_load_error(&err);
            if allow_corrupted {
                Ok(WorkspaceVault {
                    vault,
                    status: CliVaultStatus::Corrupted(msg),
                })
            } else {
                Err(CliError::failure("vault_corrupted", msg))
            }
        }
    }
}

fn format_vault_load_error(err: &StoreError) -> String {
    format!("vault.json could not be loaded: {err}")
}

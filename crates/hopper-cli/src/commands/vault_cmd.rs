//! `hopper-cli vault status | init | verify` — stateless vault lifecycle with orphan-secret guard.

use std::io::{BufRead, Write};

use hopper_core::{SecretVault, VaultHeaderStore};
use hopper_secrets::MasterKeyVault;
use hopper_storage::LocalVaultHeaderStore;
use serde::Serialize;

use crate::args::{OutputFormat, VaultAction, VaultCommandArgs};
use crate::commands::{CommandContext, load_workspace_collections, warn_load_errors};
use crate::error::{CliError, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::vault::{CliVaultStatus, open_workspace_vault, resolve_master_key};

#[derive(Debug, Serialize)]
struct VaultStatusJson {
    workspace: String,
    status: String,
    writable: bool,
    vault_file_present: bool,
    encrypted_secrets_in_collections: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct VaultInitJson {
    workspace: String,
    vault_file: String,
    initialized: bool,
}

#[derive(Debug, Serialize)]
struct VaultVerifyJson {
    workspace: String,
    verified: bool,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &VaultCommandArgs,
) -> Result<u8, CliError> {
    match args.action {
        VaultAction::Status => execute_status(ctx).await,
        VaultAction::Init => execute_init(ctx).await,
        VaultAction::Verify => execute_verify(ctx).await,
    }
}

async fn execute_status<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);

    let secret_count: usize = collections
        .iter()
        .map(|c| c.count_encrypted_secrets())
        .sum();
    let header_store = LocalVaultHeaderStore::new(ctx.workspace_dir);
    let vault_file_present = header_store.header_path().exists();
    let detail = match &vault.status {
        CliVaultStatus::Corrupted(msg) => Some(msg.clone()),
        CliVaultStatus::NoVault if secret_count > 0 => Some(format!(
            "vault.json is missing while workspace collections contain {secret_count} encrypted secret(s)"
        )),
        _ => None,
    };

    let report = VaultStatusJson {
        workspace: ctx.workspace_dir.display().to_string(),
        status: vault.status.as_str().to_owned(),
        writable: vault.status.is_writable(),
        vault_file_present,
        encrypted_secrets_in_collections: secret_count,
        detail,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("vault.status", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Vault status: {} (writable: {}, encrypted secrets: {})",
                report.status, report.writable, report.encrypted_secrets_in_collections
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            if let Some(detail) = &report.detail {
                writeln!(ctx.stdout, "Detail: {detail}")
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
        }
    }

    Ok(EXIT_OK)
}

async fn execute_init<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
) -> Result<u8, CliError> {
    let header_store = LocalVaultHeaderStore::new(ctx.workspace_dir);
    if header_store.header_path().exists() {
        return Err(CliError::failure(
            "vault_already_exists",
            format!(
                "refusing to overwrite existing vault header '{}'",
                header_store.header_path().display()
            ),
        ));
    }

    // `UI-015` orphan-secret guard: refuse to initialize a new vault when collections already
    // hold encrypted secrets from a missing vault.json.
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let existing_secrets: usize = collections
        .iter()
        .map(|c| c.count_encrypted_secrets())
        .sum();
    if existing_secrets > 0 {
        return Err(CliError::failure(
            "orphaned_secrets_present",
            format!(
                "refusing to initialize a new vault while workspace collections already contain {existing_secrets} encrypted secret(s); restore the original vault.json or clear unreadable secrets first"
            ),
        ));
    }

    let key = resolve_master_key(ctx.vault_key, false, ctx.stdin)?.ok_or_else(|| {
        CliError::usage(
            "missing_master_key",
            "supply a master key via HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key",
        )
    })?;

    let vault = MasterKeyVault::new();
    let header = vault
        .initialize(&key)
        .await
        .map_err(|err| CliError::failure("vault_init_failed", err.to_string()))?;
    header_store
        .save_header(&header)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    let report = VaultInitJson {
        workspace: ctx.workspace_dir.display().to_string(),
        vault_file: header_store.header_path().display().to_string(),
        initialized: true,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("vault.init", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Initialized workspace vault at '{}'.",
                report.vault_file
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }

    Ok(EXIT_OK)
}

async fn execute_verify<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
) -> Result<u8, CliError> {
    let header_store = LocalVaultHeaderStore::new(ctx.workspace_dir);
    let header = header_store
        .load_header()
        .await
        .map_err(|err| CliError::failure("vault_corrupted", format!("vault.json invalid: {err}")))?
        .ok_or_else(|| {
            CliError::failure(
                "vault_not_initialized",
                "no vault.json found in workspace; run 'hopper-cli vault init' first",
            )
        })?;

    let key = resolve_master_key(ctx.vault_key, false, ctx.stdin)?.ok_or_else(|| {
        CliError::usage(
            "missing_master_key",
            "supply a master key via HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key",
        )
    })?;

    let vault = MasterKeyVault::new();
    vault
        .unlock(&header, &key)
        .await
        .map_err(|err| CliError::failure("vault_verify_failed", err.to_string()))?;

    let report = VaultVerifyJson {
        workspace: ctx.workspace_dir.display().to_string(),
        verified: true,
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("vault.verify", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(ctx.stdout, "Master key verified successfully.")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }

    Ok(EXIT_OK)
}

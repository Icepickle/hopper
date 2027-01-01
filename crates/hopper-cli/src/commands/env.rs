//! `hopper-cli env list | create | delete | set | unset | default` with zero-`argv` secret safety.

use std::io::{BufRead, IsTerminal, Write};

use hopper_core::{
    CollectionStore, Environment, EnvironmentEntry, EnvironmentId, EnvironmentValue, SecretVault,
    SelectorEntry, resolve_selector,
};
use hopper_storage::LocalCollectionStore;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::args::{EnvAction, EnvCommandArgs, OutputFormat};
use crate::commands::{CommandContext, load_workspace_collections, warn_load_errors};
use crate::error::{CliError, EXIT_OK};
use crate::output::JsonEnvelope;
use crate::selector::{resolve_folder, resolve_optional_collection};
use crate::vault::{CliVaultStatus, open_workspace_vault};

#[derive(Debug, Serialize)]
struct EnvEntryJson {
    key: String,
    is_secret: bool,
    enabled: bool,
    /// Plain value or `"[SECRET]"` / `null` — never exposes secret plaintext.
    value: Option<String>,
}

#[derive(Debug, Serialize)]
struct EnvScopeJson {
    scope: String,
    entries: Vec<EnvEntryJson>,
}

#[derive(Debug, Serialize)]
struct EnvListJson {
    collection_id: String,
    collection_name: String,
    default_environment_id: Option<String>,
    scopes: Vec<EnvScopeJson>,
}

pub async fn execute<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &EnvCommandArgs,
) -> Result<u8, CliError> {
    match &args.action {
        EnvAction::List {
            collection,
            env,
            folder,
        } => {
            execute_list(
                ctx,
                collection.as_deref(),
                env.as_deref(),
                folder.as_deref(),
            )
            .await
        }
        EnvAction::Create { name, collection } => {
            execute_create_env(ctx, collection.as_deref(), name).await
        }
        EnvAction::Delete { env, collection } => {
            execute_delete_env(ctx, collection.as_deref(), env).await
        }
        EnvAction::Set {
            key,
            collection,
            env,
            folder,
            value,
            secret,
            value_stdin,
            ask_value,
            disabled,
        } => {
            execute_set(
                ctx,
                collection.as_deref(),
                env.as_deref(),
                folder.as_deref(),
                key,
                value.as_deref(),
                *secret,
                *value_stdin,
                *ask_value,
                *disabled,
            )
            .await
        }
        EnvAction::Unset {
            key,
            collection,
            env,
            folder,
        } => {
            execute_unset(
                ctx,
                collection.as_deref(),
                env.as_deref(),
                folder.as_deref(),
                key,
            )
            .await
        }
        EnvAction::Default {
            env,
            clear,
            collection,
        } => execute_default(ctx, collection.as_deref(), env.as_deref(), *clear).await,
    }
}

async fn execute_list<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    env_sel: Option<&str>,
    folder_sel: Option<&str>,
) -> Result<u8, CliError> {
    let _vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let col = resolve_optional_collection(&collections, col_sel)?;

    let mut scopes = Vec::new();
    if let Some(e_sel) = env_sel {
        let eid = find_named_env_id(col, e_sel)?;
        let env = col
            .find_environment(eid)
            .ok_or_else(|| CliError::usage("not_found", "environment not found"))?;
        scopes.push(EnvScopeJson {
            scope: format!("Environment: {} ({})", env.name(), env.id()),
            entries: env.entries().iter().map(entry_to_json).collect(),
        });
    } else if let Some(f_sel) = folder_sel {
        let fid = resolve_folder(col, f_sel)?;
        let folder = col
            .find_folder(fid)
            .ok_or_else(|| CliError::usage("not_found", "folder not found"))?;
        scopes.push(EnvScopeJson {
            scope: format!("Folder: {} ({})", folder.name(), folder.id()),
            entries: folder
                .environment_overrides()
                .iter()
                .map(entry_to_json)
                .collect(),
        });
    } else {
        scopes.push(EnvScopeJson {
            scope: "Base Environment".to_owned(),
            entries: col.base_environment().iter().map(entry_to_json).collect(),
        });
        for env in col.environments() {
            let star = if col.default_environment_id() == Some(env.id()) {
                "*"
            } else {
                ""
            };
            scopes.push(EnvScopeJson {
                scope: format!("Environment: {}{star} ({})", env.name(), env.id()),
                entries: env.entries().iter().map(entry_to_json).collect(),
            });
        }
    }

    let report = EnvListJson {
        collection_id: col.id().to_string(),
        collection_name: col.name().to_owned(),
        default_environment_id: col.default_environment_id().map(|id| id.to_string()),
        scopes,
    };

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.list", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Collection: {} ({})",
                report.collection_name, report.collection_id
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            for scope in &report.scopes {
                writeln!(ctx.stdout, "\n  {}", scope.scope)
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                if scope.entries.is_empty() {
                    writeln!(ctx.stdout, "    (empty)")
                        .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                }
                for e in &scope.entries {
                    let state = if e.enabled { "" } else { " [disabled]" };
                    let kind = if e.is_secret { " [secret]" } else { "" };
                    let val = e.value.as_deref().unwrap_or("<unset>");
                    writeln!(ctx.stdout, "    {} = {val}{kind}{state}", e.key)
                        .map_err(|err| CliError::failure("io_error", err.to_string()))?;
                }
            }
        }
    }

    Ok(EXIT_OK)
}

async fn execute_create_env<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    name: &str,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before creating environments",
        ));
    }
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let mut col = resolve_optional_collection(&collections, col_sel)?.clone();

    let env = Environment::new(name.trim())
        .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
    let eid = env.id();
    let ename = env.name().to_owned();
    col.add_environment(env);
    col.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&col)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    #[derive(Serialize)]
    struct EnvCreatedJson {
        collection_id: String,
        id: String,
        name: String,
    }
    let payload = EnvCreatedJson {
        collection_id: col.id().to_string(),
        id: eid.to_string(),
        name: ename.clone(),
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.create", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Created named environment '{ename}' ({eid}) in '{}'.",
                col.name()
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(EXIT_OK)
}

async fn execute_delete_env<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    env_sel: &str,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before deleting environments",
        ));
    }
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let mut col = resolve_optional_collection(&collections, col_sel)?.clone();
    let eid = find_named_env_id(&col, env_sel)?;
    let removed = col
        .remove_environment(eid)
        .ok_or_else(|| CliError::usage("not_found", "environment not found"))?;
    col.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&col)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    #[derive(Serialize)]
    struct EnvDeletedJson {
        collection_id: String,
        id: String,
        name: String,
    }
    let payload = EnvDeletedJson {
        collection_id: col.id().to_string(),
        id: eid.to_string(),
        name: removed.name().to_owned(),
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.delete", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Deleted named environment '{}' ({eid}).",
                removed.name()
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }
    Ok(EXIT_OK)
}

#[allow(clippy::too_many_arguments)]
async fn execute_set<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    env_sel: Option<&str>,
    folder_sel: Option<&str>,
    key: &str,
    plain_value: Option<&str>,
    secret: bool,
    value_stdin: bool,
    ask_value: bool,
    disabled: bool,
) -> Result<u8, CliError> {
    // Hard zero-argv-secret guardrail (ADR-0008 §3).
    if secret && plain_value.is_some() {
        return Err(CliError::usage(
            "secret_in_argv",
            "secret variable values cannot be passed via --value in argv; use --value-stdin or --ask-value instead",
        ));
    }
    if secret && !value_stdin && !ask_value {
        return Err(CliError::usage(
            "missing_secret_input",
            "when setting --secret, provide --value-stdin or --ask-value",
        ));
    }

    let vault = open_workspace_vault(
        ctx.workspace_dir,
        ctx.vault_key,
        value_stdin,
        ctx.stdin,
        false,
    )
    .await?;

    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before editing environment variables",
        ));
    }
    if secret && vault.status != CliVaultStatus::Unlocked {
        return Err(CliError::failure(
            "vault_not_initialized",
            "workspace vault is not initialized; run 'hopper-cli vault init' before setting encrypted secrets",
        ));
    }

    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let mut col = resolve_optional_collection(&collections, col_sel)?.clone();

    let mut entry =
        if secret {
            let secret_val = read_secret_value(value_stdin, ask_value, ctx.stdin)?;
            let enc =
                if secret_val.is_empty() {
                    None
                } else {
                    Some(vault.vault.encrypt(&secret_val).await.map_err(|err| {
                        CliError::failure("vault_encrypt_failed", err.to_string())
                    })?)
                };
            EnvironmentEntry::secret(key.trim(), enc)
                .map_err(|err| CliError::usage("invalid_key", err.to_string()))?
        } else {
            let val = if value_stdin {
                let mut buf = String::new();
                ctx.stdin.read_to_string(&mut buf).map_err(|err| {
                    CliError::failure("io_error", format!("failed reading stdin: {err}"))
                })?;
                let trimmed = buf.trim_end_matches(['\r', '\n']).to_owned();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                }
            } else {
                plain_value.map(str::to_owned)
            };
            EnvironmentEntry::plain(key.trim(), val)
                .map_err(|err| CliError::usage("invalid_key", err.to_string()))?
        };

    if disabled {
        entry.set_enabled(false);
    }

    let scope_label = if let Some(e_sel) = env_sel {
        let eid = find_named_env_id(&col, e_sel)?;
        let env = col
            .find_environment_mut(eid)
            .ok_or_else(|| CliError::usage("not_found", "environment not found"))?;
        let label = format!("Environment: {}", env.name());
        env.upsert_entry(entry);
        label
    } else if let Some(f_sel) = folder_sel {
        let fid = resolve_folder(&col, f_sel)?;
        let folder = col
            .find_folder_mut(fid)
            .ok_or_else(|| CliError::usage("not_found", "folder not found"))?;
        let label = format!("Folder: {}", folder.name());
        folder.upsert_environment_override(entry);
        label
    } else {
        col.upsert_base_environment_entry(entry);
        "Base Environment".to_owned()
    };

    col.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&col)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    #[derive(Serialize)]
    struct EnvSetJson {
        collection_id: String,
        scope: String,
        key: String,
        is_secret: bool,
        enabled: bool,
    }
    let payload = EnvSetJson {
        collection_id: col.id().to_string(),
        scope: scope_label.clone(),
        key: key.trim().to_owned(),
        is_secret: secret,
        enabled: !disabled,
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.set", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            let kind = if secret {
                "encrypted secret"
            } else {
                "variable"
            };
            writeln!(
                ctx.stdout,
                "Set {kind} '{}' in {} ({}).",
                payload.key,
                scope_label,
                col.name()
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }

    Ok(EXIT_OK)
}

async fn execute_unset<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    env_sel: Option<&str>,
    folder_sel: Option<&str>,
    key: &str,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before removing variables",
        ));
    }
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let mut col = resolve_optional_collection(&collections, col_sel)?.clone();
    let trimmed_key = key.trim();

    let (removed, scope_label) = if let Some(e_sel) = env_sel {
        let eid = find_named_env_id(&col, e_sel)?;
        let env = col
            .find_environment_mut(eid)
            .ok_or_else(|| CliError::usage("not_found", "environment not found"))?;
        let label = format!("Environment: {}", env.name());
        (env.remove_entry(trimmed_key).is_some(), label)
    } else if let Some(f_sel) = folder_sel {
        let fid = resolve_folder(&col, f_sel)?;
        let folder = col
            .find_folder_mut(fid)
            .ok_or_else(|| CliError::usage("not_found", "folder not found"))?;
        let label = format!("Folder: {}", folder.name());
        (
            folder.remove_environment_override(trimmed_key).is_some(),
            label,
        )
    } else {
        (
            col.remove_base_environment_entry(trimmed_key).is_some(),
            "Base Environment".to_owned(),
        )
    };

    if removed {
        col.bump_revision();
        LocalCollectionStore::new(ctx.workspace_dir)
            .save(&col)
            .await
            .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
    }

    #[derive(Serialize)]
    struct EnvUnsetJson {
        collection_id: String,
        scope: String,
        key: String,
        removed: bool,
    }
    let payload = EnvUnsetJson {
        collection_id: col.id().to_string(),
        scope: scope_label.clone(),
        key: trimmed_key.to_owned(),
        removed,
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.unset", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            if removed {
                writeln!(ctx.stdout, "Removed '{trimmed_key}' from {scope_label}.")
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            } else {
                writeln!(
                    ctx.stdout,
                    "Variable '{trimmed_key}' was not present in {scope_label}."
                )
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
        }
    }

    Ok(EXIT_OK)
}

async fn execute_default<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    col_sel: Option<&str>,
    env_sel: Option<&str>,
    clear: bool,
) -> Result<u8, CliError> {
    let vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, false).await?;
    if !vault.status.is_writable() {
        return Err(CliError::failure(
            "vault_locked",
            "workspace vault is locked read-only; unlock the vault before changing default environment",
        ));
    }
    let (collections, load_errors) = load_workspace_collections(ctx.workspace_dir).await?;
    warn_load_errors(&load_errors, ctx.quiet, ctx.stderr);
    let mut col = resolve_optional_collection(&collections, col_sel)?.clone();

    let (new_id, label) = if clear {
        col.set_default_environment(None)
            .map_err(|err| CliError::failure("env_error", err.to_string()))?;
        (None, "Base Only".to_owned())
    } else {
        let sel = env_sel.ok_or_else(|| {
            CliError::usage("missing_env", "specify a named environment or pass --clear")
        })?;
        let eid = find_named_env_id(&col, sel)?;
        col.set_default_environment(Some(eid))
            .map_err(|err| CliError::failure("env_error", err.to_string()))?;
        let name = col
            .find_environment(eid)
            .map(|e| e.name().to_owned())
            .unwrap_or_else(|| eid.to_string());
        (Some(eid), name)
    };

    col.bump_revision();
    LocalCollectionStore::new(ctx.workspace_dir)
        .save(&col)
        .await
        .map_err(|err| CliError::failure("storage_error", err.to_string()))?;

    #[derive(Serialize)]
    struct EnvDefaultJson {
        collection_id: String,
        default_environment_id: Option<String>,
        default_environment_name: String,
    }
    let payload = EnvDefaultJson {
        collection_id: col.id().to_string(),
        default_environment_id: new_id.map(|id| id.to_string()),
        default_environment_name: label.clone(),
    };
    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("env.default", payload).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text | OutputFormat::Junit => {
            writeln!(
                ctx.stdout,
                "Default environment for '{}' set to '{label}'.",
                col.name()
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
    }

    Ok(EXIT_OK)
}

fn read_secret_value<R: BufRead>(
    value_stdin: bool,
    ask_value: bool,
    stdin_reader: &mut R,
) -> Result<Zeroizing<String>, CliError> {
    if value_stdin {
        let mut raw = Zeroizing::new(String::new());
        stdin_reader
            .read_to_string(&mut raw)
            .map_err(|err| CliError::failure("io_error", format!("failed reading stdin: {err}")))?;
        while raw.ends_with('\n') || raw.ends_with('\r') {
            raw.pop();
        }
        return Ok(raw);
    }
    if ask_value {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::usage(
                "not_a_tty",
                "--ask-value requires an interactive TTY; use --value-stdin instead",
            ));
        }
        let val = Zeroizing::new(rpassword::prompt_password("Secret value: ").map_err(|err| {
            CliError::failure("io_error", format!("failed reading secret from TTY: {err}"))
        })?);
        return Ok(val);
    }
    unreachable!()
}

fn find_named_env_id(
    col: &hopper_core::Collection,
    selector: &str,
) -> Result<EnvironmentId, CliError> {
    let entries: Vec<SelectorEntry<EnvironmentId>> = col
        .environments()
        .iter()
        .map(|e| SelectorEntry {
            id: e.id(),
            short_name: e.name().to_owned(),
            relative_path: e.name().to_owned(),
            is_direct: true,
        })
        .collect();
    resolve_selector(&entries, None, None, selector, EnvironmentId::from_uuid).map_err(|err| {
        match err {
            hopper_core::SelectorError::AmbiguousDirect { target, candidates }
            | hopper_core::SelectorError::AmbiguousPath { target, candidates }
            | hopper_core::SelectorError::AmbiguousShortName { target, candidates } => {
                CliError::ambiguous(format!("ambiguous environment '{target}'"), candidates)
            }
            _ => CliError::usage(
                "not_found",
                format!(
                    "environment '{selector}' not found in collection '{}' (create it with 'hopper-cli env create')",
                    col.name()
                ),
            ),
        }
    })
}

fn entry_to_json(entry: &EnvironmentEntry) -> EnvEntryJson {
    let (is_secret, value) = match entry.value() {
        EnvironmentValue::Plain { value } => (false, value.clone()),
        EnvironmentValue::Secret { value: Some(_) } => (true, Some("[SECRET]".to_owned())),
        EnvironmentValue::Secret { value: None } => (true, None),
    };
    EnvEntryJson {
        key: entry.key().to_owned(),
        is_secret,
        enabled: entry.is_enabled(),
        value,
    }
}

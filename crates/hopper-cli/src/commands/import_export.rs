//! `hopper-cli import` & `hopper-cli export` — OpenAPI 3.x / Swagger 2.0, cURL (file/stdin),
//! secret-free Hopper JSON, and bounded remote HTTP(S) spec fetching.

use std::io::{BufRead, Write};

use hopper_core::{
    ApiRequest, AuthConfig, AuthValue, Collection, CollectionStore, HttpExecutor, HttpMethod,
    KeyValueEntry, OptionValue, RequestOptionsOverrides, ResolvedAuth, ResolvedEnvironment,
    SecretVault, prepare_request_with_options,
};
use hopper_http::HyperHttpExecutor;
use hopper_import::{
    HopperExportOptions, OpenApiImportOverrides, export_collection_secret_free,
    import_hopper_collection_json, parse_curl, parse_openapi_preview,
};
use hopper_storage::LocalCollectionStore;
use serde::Serialize;
use url::Url;

use crate::args::{ExportArgs, ImportArgs, ImportSourceFormat, OutputFormat};
use crate::commands::{CommandContext, load_workspace_collections};
use crate::error::{CliError, EXIT_OK};
use crate::output::{JsonEnvelope, write_output_file_atomically};
use crate::selector::resolve_collection;
use crate::vault::{CliVaultStatus, open_workspace_vault};

/// Hard 10 MiB wire and decompressed body cap for remote OpenAPI/spec downloads (ADR-0008 §5).
const MAX_REMOTE_IMPORT_BYTES: usize = 10 * 1024 * 1024;
/// Maximum redirect hops for remote spec downloads.
const MAX_REMOTE_IMPORT_REDIRECTS: usize = 5;
/// Request timeout for remote spec downloads (30 seconds).
const REMOTE_IMPORT_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Serialize)]
struct ImportReportJson {
    dry_run: bool,
    source: String,
    detected_format: &'static str,
    collection_id: String,
    collection_name: String,
    folders: usize,
    requests: usize,
    environments: usize,
    warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct ExportReportJson {
    collection_id: String,
    collection_name: String,
    output_path: String,
    env_secrets_stripped: usize,
    auth_secrets_stripped: usize,
    file_paths_stripped: usize,
}

struct ParsedImport {
    detected_format: &'static str,
    collection: Collection,
    extracted_secret: Option<hopper_core::SecretText>,
    warnings: Vec<String>,
}

pub async fn execute_import<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &ImportArgs,
) -> Result<u8, CliError> {
    if ctx.format == OutputFormat::Junit {
        return Err(CliError::usage(
            "unsupported_format",
            "--format junit is only supported for the 'test' command",
        ));
    }

    let global_proxy = args.proxy.to_global_proxy_config()?;
    let uses_stdin = args.source == "-";
    let vault = open_workspace_vault(
        ctx.workspace_dir,
        ctx.vault_key,
        uses_stdin,
        ctx.stdin,
        false,
    )
    .await?;

    let raw_input = load_import_source(&args.source, &global_proxy, ctx.stdin).await?;
    let ParsedImport {
        detected_format,
        mut collection,
        extracted_secret,
        mut warnings,
    } = parse_import_document(&raw_input, args.source_format, args.name.as_deref())?;

    if let Some(name_override) = args.name.as_deref() {
        let trimmed = name_override.trim();
        if !trimmed.is_empty() {
            collection
                .rename(trimmed)
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
        }
    }

    if !args.dry_run {
        if !vault.status.is_writable() {
            return Err(CliError::failure(
                "vault_locked",
                "workspace vault is locked read-only; provide HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key to import into this workspace",
            ));
        }

        // Apply cURL extracted literal secret parity (`UI-018`): encrypt when unlocked,
        // or keep `Secret(None)` with a clear warning in `NoVault`.
        if let Some(secret) = extracted_secret {
            match vault.status {
                CliVaultStatus::Unlocked => {
                    let encrypted = vault.vault.encrypt(secret.expose()).await.map_err(|err| {
                        CliError::failure("vault_encrypt_failed", err.to_string())
                    })?;
                    if let Some(req_id) = collection.requests().first().map(ApiRequest::id)
                        && let Some(req) = collection.find_request_mut(req_id)
                    {
                        attach_encrypted_secret_to_request(req, encrypted);
                    }
                }
                CliVaultStatus::NoVault => {
                    warnings.push(
                        "Literal credential(s) from cURL were omitted because no workspace vault is initialized; initialize a vault to store encrypted credentials."
                            .to_owned(),
                    );
                }
                CliVaultStatus::LockedReadOnly | CliVaultStatus::Corrupted(_) => unreachable!(),
            }
        }

        let store = LocalCollectionStore::new(ctx.workspace_dir);
        store
            .save(&collection)
            .await
            .map_err(|err| CliError::failure("storage_error", err.to_string()))?;
    } else if extracted_secret.is_some() && vault.status == CliVaultStatus::NoVault {
        warnings.push(
            "Literal credential(s) from cURL would be omitted because no workspace vault is initialized."
                .to_owned(),
        );
    }

    let report = ImportReportJson {
        dry_run: args.dry_run,
        source: args.source.clone(),
        detected_format,
        collection_id: collection.id().to_string(),
        collection_name: collection.name().to_owned(),
        folders: count_folders(&collection),
        requests: count_requests(&collection),
        environments: collection.environments().len(),
        warnings,
    };

    if !ctx.quiet && ctx.format == OutputFormat::Text {
        for w in &report.warnings {
            let _ = writeln!(ctx.stderr, "warning: {w}");
        }
    }

    match ctx.format {
        OutputFormat::Json => {
            let json = JsonEnvelope::new("import", report).to_json_pretty()?;
            writeln!(ctx.stdout, "{json}")
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Text => {
            let verb = if report.dry_run {
                "Would import"
            } else {
                "Imported"
            };
            writeln!(
                ctx.stdout,
                "{verb} ({}) collection '{}' ({}) — {} folder(s), {} request(s), {} environment(s)",
                report.detected_format,
                report.collection_name,
                report.collection_id,
                report.folders,
                report.requests,
                report.environments
            )
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
        }
        OutputFormat::Junit => unreachable!(),
    }

    Ok(EXIT_OK)
}

pub async fn execute_export<R: BufRead, W: Write, E: Write>(
    ctx: &mut CommandContext<'_, R, W, E>,
    args: &ExportArgs,
) -> Result<u8, CliError> {
    if ctx.format == OutputFormat::Junit {
        return Err(CliError::usage(
            "unsupported_format",
            "--format junit is only supported for the 'test' command",
        ));
    }

    let _vault =
        open_workspace_vault(ctx.workspace_dir, ctx.vault_key, false, ctx.stdin, true).await?;
    let (collections, _) = load_workspace_collections(ctx.workspace_dir).await?;
    let collection = resolve_collection(&collections, &args.collection)?;

    let (json_payload, summary) =
        export_collection_secret_free(collection, HopperExportOptions::default())
            .map_err(|err| CliError::failure("export_failed", err.to_string()))?;

    if let Some(out_path) = &args.output {
        write_output_file_atomically(out_path, json_payload.as_bytes()).await?;
        let report = ExportReportJson {
            collection_id: collection.id().to_string(),
            collection_name: collection.name().to_owned(),
            output_path: out_path.display().to_string(),
            env_secrets_stripped: summary.env_secrets_stripped,
            auth_secrets_stripped: summary.auth_secrets_stripped,
            file_paths_stripped: summary.file_paths_stripped,
        };
        match ctx.format {
            OutputFormat::Json => {
                let json = JsonEnvelope::new("export", report).to_json_pretty()?;
                writeln!(ctx.stdout, "{json}")
                    .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
            OutputFormat::Text => {
                writeln!(
                    ctx.stdout,
                    "Exported secret-free collection '{}' ({}) to '{}' (stripped {} env secret(s), {} auth secret(s), {} file path(s))",
                    report.collection_name,
                    report.collection_id,
                    report.output_path,
                    report.env_secrets_stripped,
                    report.auth_secrets_stripped,
                    report.file_paths_stripped
                )
                .map_err(|err| CliError::failure("io_error", err.to_string()))?;
            }
            OutputFormat::Junit => unreachable!(),
        }
    } else {
        write!(ctx.stdout, "{json_payload}")
            .map_err(|err| CliError::failure("io_error", err.to_string()))?;
    }

    Ok(EXIT_OK)
}

async fn load_import_source<R: BufRead>(
    source: &str,
    global_proxy: &hopper_core::GlobalProxyConfig,
    stdin_reader: &mut R,
) -> Result<String, CliError> {
    if source == "-" {
        let mut buf = String::new();
        stdin_reader
            .read_to_string(&mut buf)
            .map_err(|err| CliError::failure("io_error", format!("failed reading stdin: {err}")))?;
        return Ok(buf);
    }

    // Detect explicit URL schemes (e.g., `http://`, `https://`, `file://`, `ftp://`).
    if let Some((scheme, _)) = source.split_once("://")
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(CliError::usage(
                "invalid_url_scheme",
                format!(
                    "unsupported URL scheme '{scheme}://' for import (only http:// and https:// are allowed)"
                ),
            ));
        }
        return fetch_remote_import_url(source, global_proxy).await;
    }

    tokio::fs::read_to_string(source).await.map_err(|err| {
        CliError::failure(
            "io_error",
            format!("failed reading import file '{source}': {err}"),
        )
    })
}

async fn fetch_remote_import_url(
    raw_url: &str,
    global_proxy: &hopper_core::GlobalProxyConfig,
) -> Result<String, CliError> {
    let parsed = Url::parse(raw_url)
        .map_err(|err| CliError::usage("invalid_url", format!("invalid import URL: {err}")))?;
    let started_https = parsed.scheme().eq_ignore_ascii_case("https");
    let proxy = global_proxy
        .resolve_for_scheme(parsed.scheme())
        .map_err(|msg| CliError::usage("invalid_proxy", msg))?;

    let mut request = ApiRequest::new("Import Spec", HttpMethod::Get, raw_url)
        .map_err(|err| CliError::usage("invalid_url", err.to_string()))?;
    request.add_header(KeyValueEntry::new(
        "Accept",
        "application/json, application/yaml, text/yaml, */*",
    ));

    let opts = RequestOptionsOverrides {
        timeout_ms: Some(OptionValue::Literal(REMOTE_IMPORT_TIMEOUT_MS)),
        verify_tls: Some(OptionValue::Literal(true)),
        follow_redirects: Some(OptionValue::Literal(true)),
        max_redirects: Some(OptionValue::Literal(MAX_REMOTE_IMPORT_REDIRECTS)),
    };
    let env = ResolvedEnvironment::default();
    let mut prepared = prepare_request_with_options(&request, &env, &ResolvedAuth::None, &[&opts])
        .map_err(|issues| {
            CliError::usage(
                "invalid_url",
                format!("import URL validation failed: {issues:?}"),
            )
        })?;
    prepared.set_proxy(proxy);

    // Enforce both wire and decompressed 10 MiB caps to defend against decompression bombs.
    let executor = HyperHttpExecutor::new()
        .map_err(|err| CliError::failure("http_init_failed", err.to_string()))?
        .with_max_wire_body_bytes(MAX_REMOTE_IMPORT_BYTES)
        .with_max_decompressed_bytes(MAX_REMOTE_IMPORT_BYTES);

    let response = executor
        .execute(&prepared)
        .await
        .map_err(|err| CliError::failure("remote_fetch_failed", err.to_string()))?;

    // Reject https -> http downgrade redirects (matching `hopper-ui::update`).
    if started_https
        && response
            .redirect_chain
            .iter()
            .any(|hop| !hop.to_url.to_ascii_lowercase().starts_with("https://"))
    {
        return Err(CliError::failure(
            "insecure_redirect",
            "refused https -> http downgrade redirect while fetching remote spec",
        ));
    }

    if !(200..300).contains(&response.status) {
        return Err(CliError::failure(
            "remote_http_status",
            format!("remote import URL returned HTTP {}", response.status),
        ));
    }

    String::from_utf8(response.body).map_err(|err| {
        CliError::failure(
            "invalid_utf8",
            format!("remote import payload is not valid UTF-8: {err}"),
        )
    })
}

fn parse_import_document(
    raw: &str,
    source_format: ImportSourceFormat,
    name_override: Option<&str>,
) -> Result<ParsedImport, CliError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("empty_input", "import input is empty"));
    }

    let resolved_format = match source_format {
        ImportSourceFormat::Auto => detect_import_format(trimmed),
        other => other,
    };

    match resolved_format {
        ImportSourceFormat::Hopper => {
            let (col, summary) = import_hopper_collection_json(trimmed)
                .map_err(|err| CliError::failure("import_parse_failed", err.to_string()))?;
            let mut warnings = Vec::new();
            if summary.env_secrets_stripped > 0 || summary.auth_secrets_stripped > 0 {
                warnings.push(format!(
                    "Stripped {} env secret(s) and {} auth secret(s) from foreign Hopper JSON.",
                    summary.env_secrets_stripped, summary.auth_secrets_stripped
                ));
            }
            Ok(ParsedImport {
                detected_format: "hopper",
                collection: col,
                extracted_secret: None,
                warnings,
            })
        }
        ImportSourceFormat::Openapi => {
            let preview = parse_openapi_preview(trimmed)
                .map_err(|err| CliError::failure("import_parse_failed", err.to_string()))?;
            let warnings = preview.warnings.clone();
            let overrides = OpenApiImportOverrides {
                collection_name: name_override.map(str::to_owned),
                ..OpenApiImportOverrides::default()
            };
            let col = preview
                .build_collection(&overrides)
                .map_err(|err| CliError::failure("import_parse_failed", err.to_string()))?;
            Ok(ParsedImport {
                detected_format: "openapi",
                collection: col,
                extracted_secret: None,
                warnings,
            })
        }
        ImportSourceFormat::Curl => {
            let parsed = parse_curl(trimmed)
                .map_err(|err| CliError::failure("import_parse_failed", err.to_string()))?;
            let col_name = name_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Imported cURL");
            let mut col = Collection::new(col_name)
                .map_err(|err| CliError::usage("invalid_name", err.to_string()))?;
            col.add_request(parsed.request);
            Ok(ParsedImport {
                detected_format: "curl",
                collection: col,
                extracted_secret: parsed.extracted_secret_auth,
                warnings: parsed.warnings,
            })
        }
        ImportSourceFormat::Auto => unreachable!(),
    }
}

fn detect_import_format(trimmed: &str) -> ImportSourceFormat {
    let lower_start = trimmed
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_start.starts_with("curl ")
        || lower_start.starts_with("curl.exe ")
        || lower_start.starts_with("$ curl ")
    {
        return ImportSourceFormat::Curl;
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && val.get("schema_version").is_some()
        && val.get("openapi").is_none()
        && val.get("swagger").is_none()
    {
        return ImportSourceFormat::Hopper;
    }
    ImportSourceFormat::Openapi
}

fn attach_encrypted_secret_to_request(
    req: &mut ApiRequest,
    encrypted: hopper_core::EncryptedSecret,
) {
    let updated = match req.auth().clone() {
        AuthConfig::Bearer { .. } => AuthConfig::Bearer {
            token: AuthValue::Secret(Some(encrypted)),
        },
        AuthConfig::Basic { username, .. } => AuthConfig::Basic {
            username,
            password: AuthValue::Secret(Some(encrypted)),
        },
        AuthConfig::ApiKey { key, location, .. } => AuthConfig::ApiKey {
            key,
            value: AuthValue::Secret(Some(encrypted)),
            location,
        },
        other => other,
    };
    req.set_auth(updated);
}

fn count_folders(col: &Collection) -> usize {
    fn rec(folder: &hopper_core::Folder) -> usize {
        1 + folder.folders().iter().map(rec).sum::<usize>()
    }
    col.folders().iter().map(rec).sum()
}

fn count_requests(col: &Collection) -> usize {
    fn rec(folder: &hopper_core::Folder) -> usize {
        folder.requests().len() + folder.folders().iter().map(rec).sum::<usize>()
    }
    col.requests().len() + col.folders().iter().map(rec).sum::<usize>()
}

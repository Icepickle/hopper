//! Command-line argument definitions (`clap` derive) for `hopper-cli`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hopper_core::{GlobalProxyConfig, GlobalProxyMode};

use crate::error::CliError;

/// Release version embedded via `HOPPER_VERSION` in CI builds, falling back to `Cargo.toml`.
pub const CLI_VERSION: &str = match option_env!("HOPPER_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// Output representation selected via `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    /// JUnit XML report (supported only for the `test` subcommand).
    Junit,
}

/// Supported input formats for `hopper-cli import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImportSourceFormat {
    Auto,
    Openapi,
    Curl,
    Hopper,
}

/// Global master-key supply flags (mutually exclusive; never accepts a raw secret in `argv`).
#[derive(Debug, Clone, Default, Args)]
pub struct VaultKeyArgs {
    /// Read the runtime master key (single line) from stdin.
    #[arg(
        long,
        global = true,
        conflicts_with_all = ["master_key_file", "ask_master_key"]
    )]
    pub master_key_stdin: bool,

    /// Read the runtime master key (single trimmed line) from a permission-restricted file.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with_all = ["master_key_stdin", "ask_master_key"]
    )]
    pub master_key_file: Option<PathBuf>,

    /// Prompt interactively on the TTY (zero echo) for the runtime master key.
    #[arg(
        long,
        global = true,
        conflicts_with_all = ["master_key_stdin", "master_key_file"]
    )]
    pub ask_master_key: bool,
}

/// Outbound proxy configuration flags shared by network commands (`run`, `test`, `import`).
#[derive(Debug, Clone, Default, Args)]
pub struct ProxyArgs {
    /// Outbound proxy mode: `system` (default; honors HTTP(S)_PROXY/NO_PROXY), `direct`, or a
    /// non-secret proxy URL (`http://host:port` or `socks5://host:port`; `user:pass@` is forbidden).
    #[arg(long, value_name = "MODE_OR_URL")]
    pub proxy: Option<String>,

    /// Comma-separated bypass hosts when using a manual `--proxy` URL.
    #[arg(long, value_name = "HOSTS")]
    pub no_proxy: Option<String>,
}

impl ProxyArgs {
    /// Resolves CLI proxy flags into a validated [`GlobalProxyConfig`], defaulting to
    /// [`GlobalProxyMode::SystemEnv`] per ADR-0008 §2.
    pub fn to_global_proxy_config(&self) -> Result<GlobalProxyConfig, CliError> {
        let no_proxy = self.no_proxy.clone().unwrap_or_default();
        let Some(raw) = self.proxy.as_deref() else {
            return Ok(GlobalProxyConfig {
                mode: GlobalProxyMode::SystemEnv,
                manual_url: String::new(),
                no_proxy,
            });
        };

        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("direct") {
            return Ok(GlobalProxyConfig {
                mode: GlobalProxyMode::Direct,
                manual_url: String::new(),
                no_proxy,
            });
        }
        if trimmed.eq_ignore_ascii_case("system") || trimmed.eq_ignore_ascii_case("system_env") {
            return Ok(GlobalProxyConfig {
                mode: GlobalProxyMode::SystemEnv,
                manual_url: String::new(),
                no_proxy,
            });
        }

        GlobalProxyConfig::validate_settings(GlobalProxyMode::Manual, trimmed, &no_proxy)
            .map_err(|msg| CliError::usage("invalid_proxy", msg))?;

        Ok(GlobalProxyConfig {
            mode: GlobalProxyMode::Manual,
            manual_url: trimmed.to_owned(),
            no_proxy,
        })
    }
}

/// Environment selection flags shared by `run` and `test`.
#[derive(Debug, Clone, Default, Args)]
pub struct EnvSelectArgs {
    /// Named environment to activate (by name or UUID).
    #[arg(
        short = 'e',
        long = "env",
        value_name = "NAME_OR_UUID",
        conflicts_with = "base_only"
    )]
    pub env: Option<String>,

    /// Use only the collection Base Environment (ignore any default named environment).
    #[arg(long, conflicts_with = "env")]
    pub base_only: bool,
}

/// Native headless CLI for Hopper API workspaces, declarative tests, and CI pipelines.
#[derive(Debug, Parser)]
#[command(
    name = "hopper-cli",
    version = CLI_VERSION,
    about = "Native headless CLI for Hopper API workspaces, declarative tests, and CI pipelines.",
    after_help = "Master key auth (never passed in argv):\n  Set HOPPER_MASTER_KEY in the environment (empty string \"\" is treated as unset for fork PRs),\n  or pass --master-key-stdin, --master-key-file <PATH>, or --ask-master-key."
)]
pub struct Cli {
    /// Path to the Hopper workspace directory (defaults to HOPPER_WORKSPACE or current directory).
    #[arg(short = 'w', long, global = true, value_name = "DIR")]
    pub workspace: Option<PathBuf>,

    /// Output format (`text`, `json`, or `junit` on `test`).
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Text)]
    pub format: OutputFormat,

    /// Disable ANSI color sequences (also honors NO_COLOR).
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Suppress non-essential progress diagnostics on stderr.
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,

    #[command(flatten)]
    pub vault_key: VaultKeyArgs,

    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Resolves the target workspace directory (`--workspace` → `HOPPER_WORKSPACE` → `.`).
    #[must_use]
    pub fn resolved_workspace(&self) -> PathBuf {
        if let Some(dir) = &self.workspace {
            return dir.clone();
        }
        if let Ok(env_dir) = std::env::var("HOPPER_WORKSPACE") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        PathBuf::from(".")
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Browse collections, folders, requests (with UUIDs), environments, runnable tests, and warnings.
    Browse(BrowseArgs),

    /// Strictly read-only workspace lint: corrupt files, vault health, duplicate IDs, broken refs, DSL & template checks.
    Validate(ValidateArgs),

    /// Execute a single saved request and print its secret-redacted response and trace summary.
    Run(RunArgs),

    /// Execute bottom-up declarative test suites with CI-safe exit codes and optional JUnit XML output.
    Test(TestArgs),

    /// Import OpenAPI 3.x / Swagger 2.0 (YAML/JSON), cURL, or secret-free Hopper JSON from file, `-` (stdin), or http(s) URL.
    Import(ImportArgs),

    /// Export a collection as a secret-free `.hopper.json` snapshot.
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub struct BrowseArgs {
    /// Optional collection filter (name or UUID).
    #[arg(value_name = "COLLECTION")]
    pub collection: Option<String>,
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// Optional collection filter (name or UUID).
    #[arg(value_name = "COLLECTION")]
    pub collection: Option<String>,

    /// Treat warnings (such as unresolved required `{{var}}` placeholders) as validation failures.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Target request selector (UUID, relative path `Folder/Name`, `./Name`, or unique short name).
    #[arg(value_name = "REQUEST")]
    pub request: String,

    /// Collection containing the request (name or UUID; optional when only one collection exists).
    #[arg(short = 'c', long, value_name = "COLLECTION")]
    pub collection: Option<String>,

    #[command(flatten)]
    pub env_select: EnvSelectArgs,

    /// Include response headers in text output.
    #[arg(long)]
    pub include_headers: bool,

    #[command(flatten)]
    pub proxy: ProxyArgs,
}

#[derive(Debug, Args)]
pub struct TestArgs {
    /// Restrict execution to a specific collection (name or UUID).
    #[arg(short = 'c', long, value_name = "COLLECTION")]
    pub collection: Option<String>,

    /// Restrict execution to a specific folder inside the selected collection.
    #[arg(short = 'f', long, value_name = "FOLDER", conflicts_with = "request")]
    pub folder: Option<String>,

    /// Restrict execution to a specific request inside the selected collection.
    #[arg(short = 'r', long, value_name = "REQUEST", conflicts_with = "folder")]
    pub request: Option<String>,

    /// Named environment to run (by name or UUID).
    #[arg(
        short = 'e',
        long = "env",
        value_name = "NAME_OR_UUID",
        conflicts_with_all = ["base_only", "all_envs"]
    )]
    pub env: Option<String>,

    /// Run using only the collection Base Environment.
    #[arg(long, conflicts_with_all = ["env", "all_envs"])]
    pub base_only: bool,

    /// Run every named environment in collection order (falling back to Base Only if none exist).
    #[arg(long, conflicts_with_all = ["env", "base_only"])]
    pub all_envs: bool,

    /// Exit `0` when all executed tests pass even if secret-dependent or broken tests are Inconclusive.
    #[arg(long)]
    pub allow_inconclusive: bool,

    /// Exit `0` when the target scope contains zero runnable tests (default exits `1`).
    #[arg(long)]
    pub pass_with_no_tests: bool,

    /// Write JUnit XML results atomically to `FILE` while keeping readable stdout output.
    #[arg(long, value_name = "FILE")]
    pub junit_output: Option<PathBuf>,

    /// Write primary formatted output (`text`, `json`, or `junit`) atomically to `FILE`.
    #[arg(short = 'o', long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    #[command(flatten)]
    pub proxy: ProxyArgs,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Local file path, `-` for stdin, or an `http://` / `https://` URL.
    #[arg(value_name = "SOURCE")]
    pub source: String,

    /// Override the imported collection name.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Source format (`auto`, `openapi`, `curl`, or `hopper`).
    #[arg(long, value_enum, default_value_t = ImportSourceFormat::Auto)]
    pub source_format: ImportSourceFormat,

    /// Preview the import without persisting any collection files to disk.
    #[arg(long)]
    pub dry_run: bool,

    #[command(flatten)]
    pub proxy: ProxyArgs,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Collection to export (name or UUID).
    #[arg(value_name = "COLLECTION")]
    pub collection: String,

    /// Output file path (writes atomically, creating parent directories; defaults to stdout).
    #[arg(short = 'o', long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}

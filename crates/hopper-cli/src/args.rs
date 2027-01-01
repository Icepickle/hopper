//! Command-line argument definitions (`clap` derive) for `hopper-cli`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use hopper_core::{GlobalProxyConfig, GlobalProxyMode};

use crate::error::CliError;

/// Release version embedded via `HOPPER_VERSION` in CI builds, falling back to `Cargo.toml`.
pub const CLI_VERSION: &str = hopper_core::HOPPER_VERSION;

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

    /// Create, list, rename, or delete collections in the workspace.
    Collection(CollectionCommandArgs),

    /// Add, rename, or delete folders inside a collection.
    Folder(FolderCommandArgs),

    /// Add, update, delete, or attach inline assertions to requests.
    Request(RequestCommandArgs),

    /// Manage Base, Named, and Folder Override environment variables (secrets via stdin/TTY).
    Env(EnvCommandArgs),

    /// Read, compile, check, format, and save Hopper Test DSL scripts on any scope.
    Script(ScriptCommandArgs),

    /// Move requests/folders with impact analysis or prune broken test references.
    Tree(TreeCommandArgs),

    /// Inspect vault status, initialize vault.json, or verify a runtime master key.
    Vault(VaultCommandArgs),

    /// Print an embedded quick reference for Hopper's declarative Test DSL syntax & matchers.
    DslHelp,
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

// ---------------------------------------------------------------------------
// Slice 3: Collection, Folder, Request, Env, Script, Tree, Vault & DSL Help
// ---------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct CollectionCommandArgs {
    #[command(subcommand)]
    pub action: CollectionAction,
}

#[derive(Debug, Subcommand)]
pub enum CollectionAction {
    /// Create a new empty collection in the workspace.
    Create {
        /// Collection name.
        #[arg(value_name = "NAME")]
        name: String,

        /// Optional collection description.
        #[arg(long)]
        description: Option<String>,
    },
    /// List collections in the workspace with UUIDs and counts.
    List,
    /// Rename an existing collection.
    Rename {
        /// Target collection (name or UUID).
        #[arg(value_name = "COLLECTION")]
        collection: String,

        /// New collection name.
        #[arg(value_name = "NEW_NAME")]
        new_name: String,
    },
    /// Delete a collection file from the workspace.
    Delete {
        /// Target collection (name or UUID).
        #[arg(value_name = "COLLECTION")]
        collection: String,

        /// Preview deletion without removing the collection file.
        #[arg(long)]
        dry_run: bool,

        /// Confirm deletion (required unless --dry-run is set).
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Args)]
pub struct FolderCommandArgs {
    #[command(subcommand)]
    pub action: FolderAction,
}

#[derive(Debug, Subcommand)]
pub enum FolderAction {
    /// Add a new folder inside a collection (optionally nested under --parent).
    Add {
        /// Folder name.
        #[arg(value_name = "NAME")]
        name: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Parent folder (UUID, path, or unique name) to nest under.
        #[arg(long, value_name = "FOLDER")]
        parent: Option<String>,
    },
    /// Rename an existing folder.
    Rename {
        /// Target folder (UUID, path, `./Name`, or unique name).
        #[arg(value_name = "FOLDER")]
        folder: String,

        /// New folder name.
        #[arg(value_name = "NEW_NAME")]
        new_name: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,
    },
    /// Delete a folder (checking ancestor DSL test references first).
    Delete {
        /// Target folder (UUID, path, `./Name`, or unique name).
        #[arg(value_name = "FOLDER")]
        folder: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Preview deletion impact without writing disk.
        #[arg(long)]
        dry_run: bool,

        /// Commit deletion even if ancestor tests break (leaving them marked broken/Inconclusive).
        #[arg(long, conflicts_with = "prune_broken")]
        force: bool,

        /// Commit deletion and prune newly broken ancestor test cases & entrypoints.
        #[arg(long, conflicts_with = "force")]
        prune_broken: bool,
    },
}

#[derive(Debug, Args)]
pub struct RequestCommandArgs {
    #[command(subcommand)]
    pub action: RequestAction,
}

#[derive(Debug, Subcommand)]
pub enum RequestAction {
    /// Add a new HTTP request to a collection or folder.
    Add {
        /// Request name.
        #[arg(value_name = "NAME")]
        name: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Optional target folder inside the collection.
        #[arg(short = 'f', long, value_name = "FOLDER")]
        folder: Option<String>,

        /// HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, or custom).
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,

        /// Request URL (may include `{{var}}` templates).
        #[arg(long, value_name = "URL")]
        url: String,

        /// Optional request description.
        #[arg(long)]
        description: Option<String>,

        /// Request header in `Name: Value` format (repeatable).
        #[arg(short = 'H', long = "header", value_name = "NAME:VALUE")]
        headers: Vec<String>,

        /// Query parameter in `name=value` format (repeatable).
        #[arg(long = "query", value_name = "NAME=VALUE")]
        query_params: Vec<String>,

        /// Inline request body text.
        #[arg(long, value_name = "TEXT", conflicts_with = "body_file")]
        body: Option<String>,

        /// Read request body text from a local file.
        #[arg(long, value_name = "PATH", conflicts_with = "body")]
        body_file: Option<PathBuf>,

        /// Content-Type for `--body` / `--body-file` (defaults to `application/json` if JSON-like, else `text/plain`).
        #[arg(long, value_name = "MIME")]
        content_type: Option<String>,
    },
    /// Update fields on an existing request.
    Update {
        /// Target request (UUID, path, `./Name`, or unique short name).
        #[arg(value_name = "REQUEST")]
        request: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Rename the request.
        #[arg(long)]
        name: Option<String>,

        /// Update description.
        #[arg(long)]
        description: Option<String>,

        /// Update HTTP method.
        #[arg(short = 'X', long)]
        method: Option<String>,

        /// Update URL.
        #[arg(long)]
        url: Option<String>,

        /// Replace headers (`Name: Value`, repeatable).
        #[arg(short = 'H', long = "header", value_name = "NAME:VALUE")]
        headers: Vec<String>,

        /// Replace body text.
        #[arg(long, conflicts_with_all = ["body_file", "clear_body"])]
        body: Option<String>,

        /// Replace body text from a local file.
        #[arg(long, conflicts_with_all = ["body", "clear_body"])]
        body_file: Option<PathBuf>,

        /// Clear the request body.
        #[arg(long, conflicts_with_all = ["body", "body_file"])]
        clear_body: bool,

        /// Content-Type for updated body.
        #[arg(long)]
        content_type: Option<String>,
    },
    /// Delete a request (checking ancestor DSL test references first).
    Delete {
        /// Target request (UUID, path, `./Name`, or unique short name).
        #[arg(value_name = "REQUEST")]
        request: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Preview deletion impact without writing disk.
        #[arg(long)]
        dry_run: bool,

        /// Commit deletion even if ancestor tests break.
        #[arg(long, conflicts_with = "prune_broken")]
        force: bool,

        /// Commit deletion and prune newly broken ancestor test cases & entrypoints.
        #[arg(long, conflicts_with = "force")]
        prune_broken: bool,
    },
    /// Manage inline request assertions.
    Assert(RequestAssertCommandArgs),
}

#[derive(Debug, Args)]
pub struct RequestAssertCommandArgs {
    #[command(subcommand)]
    pub action: RequestAssertAction,
}

#[derive(Debug, Subcommand)]
pub enum RequestAssertAction {
    /// Append one inline assertion to a request (for multi-step workflows, use `hopper-cli script set`).
    Add {
        /// Target request (UUID, path, `./Name`, or unique short name).
        #[arg(value_name = "REQUEST")]
        request: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Assert exact HTTP status code (e.g., `200`) or inclusive range (e.g., `200..299`).
        #[arg(long, value_name = "CODE_OR_RANGE")]
        status: Option<String>,

        /// Assert Content-Type contains substring (e.g., `application/json`).
        #[arg(long, value_name = "MIME")]
        content_type: Option<String>,

        /// Assert response header exists (`X-Request-Id`) or equals value (`X-Env=prod`).
        #[arg(long, value_name = "NAME_OR_PAIR")]
        header: Option<String>,

        /// JSONPath expression to assert (pair with `--equals`, `--contains`, `--exists`, or `--not-null`).
        #[arg(long, value_name = "JSONPATH")]
        json: Option<String>,

        /// 1-based XPath expression to assert (pair with `--equals`, `--contains`, or `--exists`).
        #[arg(long, value_name = "XPATH")]
        xml: Option<String>,

        /// Expected equality value for `--json` or `--xml` (parses JSON booleans/numbers/null; quote strings if needed).
        #[arg(long, value_name = "VALUE", conflicts_with_all = ["contains", "exists", "not_null"])]
        equals: Option<String>,

        /// Expected substring for `--json` or `--xml`.
        #[arg(long, value_name = "TEXT", conflicts_with_all = ["equals", "exists", "not_null"])]
        contains: Option<String>,

        /// Assert the `--json` or `--xml` path exists.
        #[arg(long, conflicts_with_all = ["equals", "contains", "not_null"])]
        exists: bool,

        /// Assert the `--json` path is not null.
        #[arg(long, conflicts_with_all = ["equals", "contains", "exists"])]
        not_null: bool,

        /// Assert response duration is strictly less than milliseconds.
        #[arg(long, value_name = "MS")]
        duration_lt_ms: Option<u64>,
    },
}

#[derive(Debug, Args)]
pub struct EnvCommandArgs {
    #[command(subcommand)]
    pub action: EnvAction,
}

#[derive(Debug, Subcommand)]
pub enum EnvAction {
    /// List variables (secrets always masked as `[SECRET]`).
    List {
        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Filter to a specific named environment.
        #[arg(
            short = 'e',
            long = "env",
            value_name = "NAME_OR_UUID",
            conflicts_with = "folder"
        )]
        env: Option<String>,

        /// Filter to a specific folder's overrides.
        #[arg(short = 'f', long, value_name = "FOLDER", conflicts_with = "env")]
        folder: Option<String>,
    },
    /// Create a new named environment inside a collection.
    Create {
        /// Named environment name (e.g., `Dev`, `Staging`, `Prod`).
        #[arg(value_name = "NAME")]
        name: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,
    },
    /// Delete a named environment from a collection.
    Delete {
        /// Named environment to delete (name or UUID).
        #[arg(value_name = "ENV")]
        env: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,
    },
    /// Upsert a plain or encrypted secret variable in Base, Named, or Folder Override scope.
    Set {
        /// Variable key name.
        #[arg(value_name = "KEY")]
        key: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Target named environment (mutually exclusive with `--folder`; omit both for Base Environment).
        #[arg(
            short = 'e',
            long = "env",
            value_name = "NAME_OR_UUID",
            conflicts_with = "folder"
        )]
        env: Option<String>,

        /// Target folder overrides (mutually exclusive with `--env`).
        #[arg(short = 'f', long, value_name = "FOLDER", conflicts_with = "env")]
        folder: Option<String>,

        /// Plaintext value (forbidden with `--secret`).
        #[arg(long, value_name = "VALUE")]
        value: Option<String>,

        /// Store as an encrypted secret (requires unlocked vault and `--value-stdin` or `--ask-value`).
        #[arg(long)]
        secret: bool,

        /// Read variable value (trimmed single line or raw content) from stdin (required for non-interactive `--secret`).
        #[arg(long, conflicts_with = "ask_value")]
        value_stdin: bool,

        /// Prompt interactively on the TTY (zero echo) for the secret value.
        #[arg(long, conflicts_with = "value_stdin")]
        ask_value: bool,

        /// Mark the variable disabled without deleting it.
        #[arg(long)]
        disabled: bool,
    },
    /// Remove a variable from Base, Named, or Folder Override scope.
    Unset {
        /// Variable key name.
        #[arg(value_name = "KEY")]
        key: String,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Target named environment.
        #[arg(
            short = 'e',
            long = "env",
            value_name = "NAME_OR_UUID",
            conflicts_with = "folder"
        )]
        env: Option<String>,

        /// Target folder overrides.
        #[arg(short = 'f', long, value_name = "FOLDER", conflicts_with = "env")]
        folder: Option<String>,
    },
    /// Set or clear a collection's default named environment.
    Default {
        /// Named environment to mark as default (omit when using `--clear`).
        #[arg(
            value_name = "ENV",
            required_unless_present = "clear",
            conflicts_with = "clear"
        )]
        env: Option<String>,

        /// Clear the collection's default named environment (reverts to Base Only).
        #[arg(long)]
        clear: bool,

        /// Target collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct ScriptScopeArgs {
    /// Target collection (name or UUID; optional when only one collection exists).
    #[arg(short = 'c', long, value_name = "COLLECTION")]
    pub collection: Option<String>,

    /// Target folder scope inside the collection.
    #[arg(short = 'f', long, value_name = "FOLDER", conflicts_with = "request")]
    pub folder: Option<String>,

    /// Target request scope inside the collection.
    #[arg(short = 'r', long, value_name = "REQUEST", conflicts_with = "folder")]
    pub request: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScriptCommandArgs {
    #[command(subcommand)]
    pub action: ScriptAction,
}

#[derive(Debug, Subcommand)]
pub enum ScriptAction {
    /// Print the formatted Hopper Test DSL script for a Collection, Folder, or Request.
    Get {
        #[command(flatten)]
        scope: ScriptScopeArgs,
    },
    /// Compile, validate (including upward parent reference guard), and save a DSL script.
    Set {
        #[command(flatten)]
        scope: ScriptScopeArgs,

        /// Read DSL source from a file.
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with = "stdin",
            required_unless_present = "stdin"
        )]
        file: Option<PathBuf>,

        /// Read DSL source from stdin.
        #[arg(long, conflicts_with = "file", required_unless_present = "file")]
        stdin: bool,
    },
    /// Compile and validate a DSL script without writing disk (checks stored suite if neither --file nor --stdin is given).
    Check {
        #[command(flatten)]
        scope: ScriptScopeArgs,

        /// Optional DSL file to check against this scope.
        #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
        file: Option<PathBuf>,

        /// Read DSL source from stdin to check against this scope.
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
    },
    /// Format a DSL script canonically (prints to stdout; pass `--write` to update stored suite).
    Format {
        #[command(flatten)]
        scope: ScriptScopeArgs,

        /// Optional DSL file to format instead of the stored suite.
        #[arg(long, value_name = "PATH", conflicts_with = "stdin")]
        file: Option<PathBuf>,

        /// Read DSL source from stdin to format.
        #[arg(long, conflicts_with = "file")]
        stdin: bool,

        /// Persist the canonically formatted suite back onto the collection.
        #[arg(long)]
        write: bool,
    },
}

#[derive(Debug, Args)]
pub struct TreeCommandArgs {
    #[command(subcommand)]
    pub action: TreeAction,
}

#[derive(Debug, Subcommand)]
pub enum TreeAction {
    /// Move a Request or Folder within or across collections with impact analysis & destination-first writes.
    Move {
        /// Source collection (name or UUID; optional when only one collection exists).
        #[arg(short = 'c', long, value_name = "COLLECTION")]
        collection: Option<String>,

        /// Folder to move (mutually exclusive with `--request`).
        #[arg(
            short = 'f',
            long,
            value_name = "FOLDER",
            conflicts_with = "request",
            required_unless_present = "request"
        )]
        folder: Option<String>,

        /// Request to move (mutually exclusive with `--folder`).
        #[arg(
            short = 'r',
            long,
            value_name = "REQUEST",
            conflicts_with = "folder",
            required_unless_present = "folder"
        )]
        request: Option<String>,

        /// Destination collection (name or UUID; defaults to source collection).
        #[arg(long, value_name = "COLLECTION")]
        to_collection: Option<String>,

        /// Destination folder inside `--to-collection` (omit to move to collection root).
        #[arg(long, value_name = "FOLDER")]
        to_folder: Option<String>,

        /// Preview impact analysis without writing disk.
        #[arg(long)]
        dry_run: bool,

        /// Commit move even if ancestor tests break (leaving them marked broken/Inconclusive).
        #[arg(long, conflicts_with = "prune_broken")]
        force: bool,

        /// Commit move and prune newly broken ancestor test cases & entrypoints.
        #[arg(long, conflicts_with = "force")]
        prune_broken: bool,
    },
    /// Preview or prune broken test references across a collection or the entire workspace.
    Prune {
        /// Optional collection filter (name or UUID).
        #[arg(value_name = "COLLECTION")]
        collection: Option<String>,

        /// Preview exact removed cases & entrypoints without modifying disk.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args)]
pub struct VaultCommandArgs {
    #[command(subcommand)]
    pub action: VaultAction,
}

#[derive(Debug, Subcommand)]
pub enum VaultAction {
    /// Report workspace vault status (`no_vault`, `locked_read_only`, `unlocked`, or `corrupted`).
    Status,
    /// Initialize `vault.json` using a runtime master key (refuses to overwrite existing vault or orphan secrets).
    Init,
    /// Verify that the supplied runtime master key unlocks `vault.json`.
    Verify,
}

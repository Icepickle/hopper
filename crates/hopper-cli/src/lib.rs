//! Headless CLI library for Hopper (`hopper-cli`, ADR-0008).

pub mod args;
pub mod commands;
pub mod error;
pub mod output;
pub mod selector;
pub mod vault;

use std::ffi::OsString;
use std::io::{BufRead, Write};

use clap::Parser;

use crate::args::{Cli, Command, OutputFormat};
use crate::error::{CliError, EXIT_USAGE};

/// Parses CLI arguments and executes the requested command against injectable I/O streams,
/// returning the deterministic process exit code (`0`, `1`, or `2`).
pub async fn run_cli<I, T, R, W, E>(args: I, stdin: &mut R, stdout: &mut W, stderr: &mut E) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    R: BufRead,
    W: Write,
    E: Write,
{
    let parsed = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = match err.exit_code() {
                0 => 0,
                _ => EXIT_USAGE,
            };
            if code == 0 {
                let _ = write!(stdout, "{err}");
            } else {
                let _ = write!(stderr, "{err}");
            }
            return code;
        }
    };

    let format = parsed.format;
    let workspace_dir = parsed.resolved_workspace();
    let result = dispatch(&parsed, &workspace_dir, stdin, stdout, stderr).await;

    match result {
        Ok(code) => code,
        Err(err) => {
            emit_error(&err, format, stdout, stderr);
            err.exit_code
        }
    }
}

async fn dispatch<R: BufRead, W: Write, E: Write>(
    cli: &Cli,
    workspace_dir: &std::path::Path,
    stdin: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<u8, CliError> {
    if cli.format == OutputFormat::Junit && !matches!(cli.command, Command::Test(_)) {
        return Err(CliError::usage(
            "unsupported_format",
            "--format junit is only supported for the 'test' command",
        ));
    }

    let mut ctx = commands::CommandContext {
        workspace_dir,
        format: cli.format,
        quiet: cli.quiet,
        vault_key: &cli.vault_key,
        stdin,
        stdout,
        stderr,
    };
    match &cli.command {
        Command::Browse(args) => commands::browse::execute(&mut ctx, args).await,
        Command::Validate(args) => commands::validate::execute(&mut ctx, args).await,
        Command::Run(args) => commands::run::execute(&mut ctx, args).await,
        Command::Test(args) => commands::test::execute(&mut ctx, args).await,
        Command::Import(args) => commands::import_export::execute_import(&mut ctx, args).await,
        Command::Export(args) => commands::import_export::execute_export(&mut ctx, args).await,
        Command::Collection(args) => commands::crud::execute_collection(&mut ctx, args).await,
        Command::Folder(args) => commands::crud::execute_folder(&mut ctx, args).await,
        Command::Request(args) => commands::crud::execute_request(&mut ctx, args).await,
        Command::Env(args) => commands::env::execute(&mut ctx, args).await,
        Command::Script(args) => commands::script::execute(&mut ctx, args).await,
        Command::Tree(args) => commands::tree::execute(&mut ctx, args).await,
        Command::Vault(args) => commands::vault_cmd::execute(&mut ctx, args).await,
        Command::DslHelp => commands::script::execute_dsl_help(&mut ctx),
    }
}

fn emit_error<W: Write, E: Write>(
    err: &CliError,
    format: OutputFormat,
    stdout: &mut W,
    stderr: &mut E,
) {
    match format {
        OutputFormat::Json => {
            let _ = writeln!(stdout, "{}", err.to_json_pretty());
        }
        OutputFormat::Text | OutputFormat::Junit => {
            let _ = writeln!(stderr, "{}", err.to_text());
        }
    }
}

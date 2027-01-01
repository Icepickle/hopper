//! `hopper-cli` binary entrypoint.

use std::io;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let stdin = io::stdin();
    let mut stdin_lock = stdin.lock();
    let stdout = io::stdout();
    let mut stdout_lock = stdout.lock();
    let stderr = io::stderr();
    let mut stderr_lock = stderr.lock();

    let code = hopper_cli::run_cli(
        std::env::args_os(),
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    )
    .await;
    ExitCode::from(code)
}

//! `mpass`, the Maurus Pass terminal client.
#![forbid(unsafe_code)]

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "for the commands, still to come")
)]
mod error;
mod hygiene;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "for the commands, still to come")
)]
mod prompt;
#[cfg(test)]
mod test_child;

use std::io::Write;
use std::process::ExitCode;

use error::CliError;

/// Returns instead of calling `process::exit`, so that everything is dropped:
/// the session closes, its write-ahead log is folded in and secrets are wiped.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Not `eprintln!`, which panics if standard error is closed.
            let _ = writeln!(std::io::stderr(), "mpass: {error}");
            ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1))
        }
    }
}

fn run() -> Result<(), CliError> {
    // Before anything else. Only `init` shows the warnings.
    let _warnings = hygiene::harden_process()?;
    Ok(())
}

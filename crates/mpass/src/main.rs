//! `mpass`, the Maurus Pass terminal client.
#![forbid(unsafe_code)]
// All output goes through `render`; see also `clippy.toml`.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

mod cli;
mod clipboard;
mod commands;
mod error;
mod hygiene;
mod prompt;
mod render;
#[cfg(test)]
#[expect(clippy::disallowed_methods, reason = "writes past the test harness")]
mod test_child;

use std::process::ExitCode;

use clap::Parser;

use cli::Cli;
use error::CliError;
use render::{Piece, safe, safe_lines, warn, warn_row};

/// Returns instead of calling `process::exit`, so that everything is dropped:
/// the session closes, its write-ahead log is folded in and secrets are wiped.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1))
        }
    }
}

fn run() -> Result<(), CliError> {
    // Before anything else. Only `init` shows the warnings.
    let warnings = hygiene::harden_process()?;
    match Cli::try_parse() {
        Ok(cli) => commands::run(cli.command, &warnings),
        // `--help` and `--version` come as errors too.
        Err(error) if !error.use_stderr() => {
            let text = error.render().to_string();
            render::print(&[&safe_lines(text.trim_end())])
        }
        Err(_) => Err(usage_error()),
    }
}

/// What is wrong with the arguments. The message repeats some of them between
/// line breaks of its own, so they are escaped first, and parsed again.
fn usage_error() -> CliError {
    let escaped = std::env::args_os().map(|arg| safe(&arg.to_string_lossy()).text().to_owned());
    CliError::Usage(match Cli::try_parse_from(escaped) {
        Err(error) if error.use_stderr() => {
            let text = error.render().to_string();
            // `mpass: ` is put before it.
            text.trim_start_matches("error: ").trim_end().to_owned()
        }
        // The replacement made them acceptable.
        _ => "an argument is not valid UTF-8 text".to_owned(),
    })
}

fn report(error: &CliError) {
    let text = error.to_string();
    let text = match error {
        // From clap, in several lines.
        CliError::Usage(_) => safe_lines(&text),
        _ => safe(&text),
    };
    warn(&[&"mpass: ", &text]);
    if let CliError::Ambiguous(labels) | CliError::WhichVault(_, labels) = error {
        for label in labels {
            warn_row(&label.row());
        }
    }
}

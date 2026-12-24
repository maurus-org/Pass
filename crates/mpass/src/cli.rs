//! The command line.
//!
//! No argument may ever take a secret: other users can read the arguments of a
//! running program. A test in `tests/e2e.rs` lists every flag there is.

use clap::{Args, Parser, Subcommand};

use crate::commands::r#gen::{DEFAULT_LENGTH, DEFAULT_WORDS};

const PRIVACY: &str = "\
Names given as arguments, such as the title of an item, can be seen by other
users of this machine while the command runs (in the process list). The id
prefix that `mpass list` shows works in place of a title and gives nothing away.

Everything else, passwords above all, is asked for on the terminal.";

/// Maurus Pass, a password manager for the terminal
#[derive(Debug, Parser)]
#[command(
    name = "mpass",
    version,
    after_help = PRIVACY,
    // Without a command: an error that names the commands, not the whole help.
    arg_required_else_help = false
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create your account and a first vault
    Init,
    /// Show your Secret Key again, to write it down
    EmergencyKit,
    /// List, create, rename or delete vaults
    #[command(subcommand, arg_required_else_help = false)]
    Vault(VaultCommand),
    /// Add a login or a note
    #[command(subcommand, arg_required_else_help = false)]
    Add(AddCommand),
    /// List items: id prefix, title, username and web addresses
    List {
        /// Only items with this text in the title, username or an address
        query: Option<String>,
        /// Only items of this vault (name or id prefix)
        #[arg(long, allow_hyphen_values = true)]
        vault: Option<String>,
    },
    /// Show an item, with its secrets masked
    Show {
        #[command(flatten)]
        item: ItemArg,
        /// Show the password, TOTP secret, notes and hidden fields too
        #[arg(long)]
        reveal: bool,
    },
    /// Change an item
    Edit(ItemArg),
    /// Delete an item, after asking
    Rm(ItemArg),
    /// Generate a password or passphrase, without storing it
    Gen(GenArgs),
    /// Show the current one-time code of an item
    Totp(ItemArg),
}

#[derive(Debug, Args)]
pub struct ItemArg {
    /// Id prefix of at least 4 characters, title, or part of the title. An id
    /// prefix wins over a title, and a whole title over a part
    pub item: String,
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// List the vaults
    List,
    /// Create a vault
    Create {
        /// Its name, at most 256 bytes
        name: String,
    },
    /// Rename a vault
    Rename {
        /// Its present name, or id prefix of at least 4 characters
        vault: String,
        /// Its new name
        name: String,
    },
    /// Delete an empty vault
    Delete {
        /// Its name, or id prefix of at least 4 characters
        vault: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AddCommand {
    /// Add a username and password, with addresses, TOTP secret and notes
    Login {
        /// The vault to add it to (name or id prefix)
        #[arg(long, allow_hyphen_values = true)]
        vault: Option<String>,
        /// Generate the password instead of asking for it
        #[arg(long)]
        generate: bool,
    },
    /// Add a secure note
    Note {
        /// The vault to add it to (name or id prefix)
        #[arg(long, allow_hyphen_values = true)]
        vault: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct GenArgs {
    /// Number of characters, 8 to 128
    #[arg(long, value_name = "N", default_value_t = DEFAULT_LENGTH)]
    pub length: usize,
    /// A passphrase of N words instead, 4 to 20 (6 if N is left out)
    #[arg(
        long,
        value_name = "N",
        num_args = 0..=1,
        default_missing_value = DEFAULT_WORDS,
        conflicts_with_all = ["length", "no_symbols", "no_digits", "no_upper"]
    )]
    pub words: Option<usize>,
    /// Leave out symbols
    #[arg(long)]
    pub no_symbols: bool,
    /// Leave out digits
    #[arg(long)]
    pub no_digits: bool,
    /// Leave out capital letters
    #[arg(long)]
    pub no_upper: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}

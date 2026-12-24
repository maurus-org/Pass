//! The command line.
//!
//! No argument may ever take a secret: other users can read the arguments of a
//! running program. A test in `tests/e2e.rs` lists every flag there is.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::clipboard;
use crate::commands::r#gen::{DEFAULT_LENGTH, DEFAULT_WORDS};

const PRIVACY: &str = "\
Names given as arguments, such as the title of an item, can be seen by other
users of this machine while the command runs (in the process list). The id
prefix that `mpass list` shows works in place of a title and gives nothing away.

Everything else, passwords above all, is asked for on the terminal.

In titles, names and lists, characters that could deceive you, such as curly
quotes, repeated spaces and invisible characters, are written as \\u{...}.
Elsewhere, only control characters and invisible ones are.";

const LIST: &str = "\
On a terminal, every item takes one line, and … marks a text that was cut: `mpass
show` gives it whole. In a file or a pipe, nothing is cut.

Characters that could deceive you, such as curly quotes, repeated spaces and
invisible characters, are written as \\u{...}.";

const PASSWD: &str = "\
Your vaults, items, Secret Key and account keys stay the same; the keys are only
locked again with the new password. So whoever has a copy of the data directory
from before the change AND the old password can open that copy, and with the keys
in it any later copy of your vault too. Make a new backup under a new name, check
that it opens (see `mpass export --help`), then delete the ones you made before.

If someone may already have both, a new master password does not help. Make a new
vault with `mpass init`, with a new master password, in another directory (set
MPASS_DATA_DIR), add your items there, and change the passwords and other
secrets in them, such as TOTP secrets and recovery codes, on every site: the old
ones are known.";

const EXPORT: &str = "\
FILE must not exist yet. Only you can read it (mode 0600). It holds every item
of every vault, but no deleted ones, and no Secret Key. If mpass is killed
while it writes, an incomplete FILE can be left: delete it.

An encrypted export is protected by its passphrase alone. `mpass gen --words 6`
makes a good one. Do not use a master password for it, neither the present one,
which is refused, nor an earlier or future one.

`mpass import FILE` reads an encrypted export back, but not a plaintext one. To
move to a new computer: `mpass init` there, then `mpass import FILE`. That is a
new account, with a new Secret Key.

An encrypted export has limits: 64 MiB, 1,000 vaults, 100,000 items, and
1,000,000 custom fields and web addresses. A backup has none.

To make a backup that keeps the same account, copy the WHOLE data directory while
mpass is not running, and restore it into an empty directory that only you can
open (chmod 700). If it is open to others, mpass refuses it and prints the
command to run. Give every copy a new name: copied onto an older one, it can end
up inside that. A copy opens with the master password of the time it was made.
Check it with `MPASS_DATA_DIR=COPY mpass list`, COPY being its full path, before
you delete older ones.

The data directory is $MPASS_DATA_DIR if that is set, else
$XDG_DATA_HOME/maurus-pass, else ~/.local/share/maurus-pass. A copy of only
vault.db and secret-key can lack changes that are still in vault.db-wal, and
restoring next to a vault.db-wal that was left there can apply the wrong ones.
Such a copy holds your Secret Key, so only your master password protects it.";

const IMPORT: &str = "\
FILE is one that `mpass export --encrypted FILE` made, on this computer or
another. mpass asks for the passphrase of the file, shows what it would add, and
asks before it adds anything. Everything is added, or nothing.

Nothing that you have is changed. Every vault in the file becomes a new vault. If
you already have items, all of them are called \"NAME (imported)\". If you have
none, as after `mpass init`, they keep their names, and one called like an empty
vault that you have goes into that. Importing a file again makes a second copy.

Whoever made the file chose everything in it. Import only files you made or
trust: a login in it could have the title of one of yours, but the web address
and password of someone else.

To restore on a new computer: `mpass init`, then `mpass import FILE`. That is a
new account, with a new Secret Key. `mpass export --help` tells how to make a
backup that keeps the same account.";

const EDIT: &str = "\
Without --generate, mpass asks about every part of the item. Enter alone keeps
what is there. Passwords and hidden fields are asked for twice.

With --generate, the present password is not kept. If the site asks for it before
it takes a new one, copy it first: `mpass get ITEM --copy`. `mpass get --help` tells
what the clipboard does with a copied password.";

const CLIPBOARD: &str = "\
With --copy, the clipboard is cleared after 30 seconds if it still holds the
value, also if you have closed the terminal. What you copy after it is left
alone. Clearing cannot undo what happened before it: every program you run can
read the clipboard meanwhile, and what was pasted stays where it was pasted.
Copying the same value again does not extend the 30 seconds.

The value is marked as a password, so that clipboard managers do not keep it.
Not all of them respect that. cliphist does from version 0.5.0 on, and only with
wl-clipboard 2.3.0 or newer; with an older one of either, the value STAYS in its
history. Remove it there, or do not use --copy.

If a value holds control characters, mpass asks before it copies it: pasted into
a terminal, it could run commands.

Only the clipboard for Ctrl-V is used, not the selection that the middle mouse
button pastes.";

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
    /// List items: id prefix, vault (if there are several), title, username and
    /// web addresses
    #[command(after_help = LIST)]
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
    /// Copy one value of an item to the clipboard
    #[command(after_help = CLIPBOARD)]
    Get {
        #[command(flatten)]
        item: ItemArg,
        /// password (if left out), username, url (the first), totp (the current
        /// code, not the secret) or the name of a custom field
        field: Option<String>,
        /// Copy it, and clear the clipboard after 30 seconds. Needed: without
        /// it nothing happens, as `get` never prints anything secret
        #[arg(long)]
        copy: bool,
    },
    /// Change an item
    #[command(after_help = EDIT)]
    Edit {
        #[command(flatten)]
        item: ItemArg,
        /// Only replace the password by a generated one, after asking
        #[arg(long)]
        generate: bool,
        /// Copy the generated password, and clear the clipboard after 30 seconds
        #[arg(long, requires = "generate")]
        copy: bool,
    },
    /// Delete an item, after asking
    Rm(ItemArg),
    /// Generate a password or passphrase, without storing it
    #[command(after_help = CLIPBOARD)]
    Gen(GenArgs),
    /// Show the current one-time code of an item
    #[command(after_help = CLIPBOARD)]
    Totp {
        #[command(flatten)]
        item: ItemArg,
        /// Copy it instead, and clear the clipboard after 30 seconds
        #[arg(long)]
        copy: bool,
    },
    /// Change the master password
    #[command(after_help = PASSWD)]
    Passwd,
    /// Write all items to a file, encrypted or as plain text
    #[command(after_help = EXPORT)]
    Export(ExportArgs),
    /// Add the vaults of an encrypted export
    #[command(after_help = IMPORT)]
    Import {
        /// The file that `mpass export --encrypted FILE` made
        file: PathBuf,
    },
    /// Holds the clipboard for a `--copy` that has ended; see `clipboard`
    #[command(name = clipboard::SERVE, hide = true)]
    ClipServe { seconds: u32 },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct ExportArgs {
    /// Write FILE encrypted, with a passphrase of its own
    #[arg(long, value_name = "FILE")]
    pub encrypted: Option<PathBuf>,
    /// Write FILE as JSON that anyone who gets it can read
    #[arg(long, value_name = "FILE")]
    pub plaintext: Option<PathBuf>,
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
    /// Copy it instead of printing it, and clear the clipboard after 30 seconds
    #[arg(long)]
    pub copy: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}

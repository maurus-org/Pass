# Maurus Pass

A password manager for the Linux terminal. The program is called `mpass`. It
keeps logins and notes in an encrypted file on your computer.

**State: early, and local only.** There is no sync, no sharing with other people
and no graphical program yet. They are planned; see the
[design](docs/superpowers/specs/2026-12-23-maurus-pass-design.md).

**Not audited.** AI agents wrote and reviewed this software. No independent human
expert has audited it. Think about that before you trust it with passwords that
matter, and keep another copy of what you cannot afford to lose.

Copyright (C) 2026 Maurus

License: GNU General Public License, version 3 only (`GPL-3.0-only`), see
[LICENSE](LICENSE). Two data files keep their own licenses: the
[passphrase word list](crates/maurus-core/data/README.md) and the
[list of common passwords](crates/mpass/data/README.md).

## Install

You need Linux, git, a C compiler such as `gcc` (SQLite is built from source) and
[Rust through rustup](https://rustup.rs), which fetches the right version by
itself.

```sh
git clone https://github.com/maurus-org/pass
cd pass
cargo build --release --locked -p mpass
install -Dm755 target/release/mpass ~/.local/bin/mpass
```

`~/.local/bin` has to be in your `PATH`. `mpass --version` then answers
`mpass 0.1.0`.

## First steps

1. Create your vault:

   ```sh
   mpass init
   ```

   It asks for a master password of at least 12 characters, twice. Nobody can
   reset it: if you forget it, your data is lost. `mpass gen --words` suggests
   a good one.

   Then it shows your [Secret Key](#the-secret-key). Write it down on paper. To
   confirm it, type its last group of five characters.

   Most systems limit how much memory a program may lock. There, `init` warns:
   `memory locking is unavailable; secrets may reach swap`. Everything works, but
   an encrypted disk, swap included, is safer.

2. Add a login. Enter alone skips a question:

   ```sh
   mpass add login
   ```

   With `--generate`, `mpass` makes the password for you.

3. Look at it:

   ```sh
   mpass list
   mpass show bank
   ```

   `show bank` finds the item whose title contains "bank", in any case. If several
   do, `mpass` lists them. Secrets are masked until you add `--reveal`.

Every command that opens your vault asks for the master password. No program
keeps your vault open in the background.

## Daily use

| Command | What it does |
|---|---|
| `mpass list [TEXT]` | List items, or those with TEXT in the title, user name or address |
| `mpass show ITEM` | Show an item, with its secrets masked |
| `mpass show ITEM --reveal` | Show everything |
| `mpass get ITEM --copy` | Copy the password; the clipboard is cleared after 30 seconds |
| `mpass get ITEM username --copy` | The same for `username`, `url`, `totp` or the name of a field of your own |
| `mpass totp ITEM` | Show the current one-time code |
| `mpass add login`, `mpass add note` | Add an item |
| `mpass edit ITEM`, `mpass rm ITEM` | Change or delete one |
| `mpass edit ITEM --generate --copy` | Replace its password by a generated one, and copy that |
| `mpass gen`, `mpass gen --words` | Make a password of 20 characters, or a passphrase of 6 words |
| `mpass vault list` | List vaults; also `create`, `rename` and `delete` |
| `mpass passwd` | Change the master password |
| `mpass export`, `mpass import` | See [Backups](#backups) |

`mpass --help` and `mpass COMMAND --help` say more.

ITEM is a title, a part of one, or the start of the id that `mpass list` shows,
such as `3b83`. **The id is the private way:** a title that you type as an
argument can be seen by other users of the computer while the command runs, and
stays in the history of your shell.

Notes end with Ctrl-D on an empty line. If you paste text with Windows line ends
(CR LF), an empty line appears after every line: convert it first.

If the disk is full, reading still works, and saving offers to try again once you have
made room. Reading also works from a disk or directory that cannot be written, such as
a mounted backup, but not if it holds a `vault.db-wal` that is not empty and no
`vault.db-shm`, or only the second: then copy the directory to a disk that can be
written first.

## The Secret Key

`mpass init` makes a random key that looks like
`M1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XX`. Your vault opens only with both the master
password and this key. You do not type it: it is in the file `secret-key`, next to
the vault.

**Today** it protects little. Nothing leaves your computer, and whoever copies the
whole data directory has the key as well. It helps if only the file `vault.db` gets
into other hands, or if you lose the file `secret-key`: with the key on paper, you
can make that file again, and `mpass` tells you how.

**Later**, with a sync server, it is what makes a stolen server database useless for
guessing passwords. You will also need it to add a new device.

`mpass emergency-kit` shows the key again.

## Backups

Your data is in one directory: `$MPASS_DATA_DIR` if that is set, else
`$XDG_DATA_HOME/maurus-pass`, else `~/.local/share/maurus-pass`. The commands below
are for the last one.

### Copy the data directory

This keeps everything: the same account, the same Secret Key, all vaults. Do it
while no `mpass` is running, and copy the **whole** directory, not single files.
Every backup needs a new name, which the date gives it here:

```sh
cp -aT ~/.local/share/maurus-pass ~/mpass-backup-$(date +%F-%H%M%S)
```

Never copy onto an older backup: the two would get mixed up.

A copy on another disk is worth more than one next to the original. **The copy
includes your Secret Key, so only your master password protects it.**

A backup opens with the master password that you had when you made it, not with a
later one. Check that a new backup opens before you delete older ones, with its name
in place of this one:

```sh
MPASS_DATA_DIR=~/mpass-backup-2026-12-24-183000 mpass list
```

To restore it, move away what is there first, if there is anything:

```sh
mv -T ~/.local/share/maurus-pass ~/mpass-old-$(date +%F-%H%M%S)
cp -aT ~/mpass-backup-2026-12-24-183000 ~/.local/share/maurus-pass
```

On a new computer, make the directory `~/.local/share` first if it is missing.

If other users could open the restored files, `mpass` refuses them and prints the
command that corrects it.

### Encrypted export

```sh
mpass export --encrypted ~/mpass.export
mpass import ~/mpass.export
```

The export is one file with all items, protected by a passphrase of its own. It has
no Secret Key, so choose a strong passphrase: `mpass gen --words 6` makes one.

`import` adds the items as new ones and changes nothing that you have. Use it to
move items to another vault or computer, after `mpass init` there. That is a new
account with a new Secret Key. If you already have items, the imported vaults are
marked `(imported)`. Import only files that you made or trust. With more than 5,000
items, commands get slow.

`mpass export --plaintext FILE` writes everything as readable JSON. `mpass` cannot
import that.

## Changing the master password

`mpass passwd` locks the same keys with a new password. It does **not** lock out
someone who has an old copy of your data directory and knows the old password: with
those, they can open later copies of your vault too. So [make a new
backup](#copy-the-data-directory) afterwards, check that it opens, and only then delete
the old ones.

If someone may already have both, make a new vault, with a new master password, in
another directory:

```sh
MPASS_DATA_DIR=~/second-vault mpass init
```

`mpass` uses that directory only when the variable is set. Bring your items there with
an [encrypted export](#encrypted-export), and change the passwords and other secrets on
every site: the old ones are known.

## The clipboard

`--copy` needs Wayland or X11. The value is cleared after 30 seconds, unless you have
copied something else. If a value holds control characters, `mpass` asks before it copies
it: pasted into a terminal, it could run commands. The clipboard has limits:

- Every program that you run can read the clipboard in that time.
- **Clipboard histories can keep a copy.** `mpass` marks the value as a password, but
  not every history respects that. `cliphist` does from version 0.5.0 on, and only
  with `wl-clipboard` 2.3.0 or newer. With an older one of either, the password stays
  in the history. Try yours once with a password that does not matter.

## What it protects against

- **Someone who gets your disk or a backup** cannot read your items without the
  master password. They can guess it, but each guess is slow and needs much memory.
  They do see how many vaults and items there are, and roughly how large.
- **Not everything on your disk is encrypted by `mpass`.** Swap and the image that
  hibernation writes can hold secrets that were in memory. Plaintext exports and
  clipboard histories may be there too. So encrypt the whole disk, swap included.
- **Other users of the same computer** cannot open the files.
- **Not against malware that runs as you**, or as root. It can record what you type.
- **Not against someone who can change your files** and puts back an older state, such
  as an old password of an item. `mpass` cannot notice that yet.

[SECURITY.md](SECURITY.md) has the details, all known limits, and how to report a
problem in private.

## Testing

[TESTING.md](TESTING.md) lists every command and a set of steps to try, for people who
test `mpass`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

# Security

This describes what `mpass` does today: a program for one person on one Linux
computer. The [design](docs/superpowers/specs/2026-12-23-maurus-pass-design.md) also
describes a server, organizations and sharing. None of that is built, and nothing
here is about it.

**No independent human expert has audited this software.** It was written and reviewed
by AI agents ([how](#how-it-was-reviewed)).

## Threat model

Protected against:

- **Theft of the disk, the database file or a backup.** Reading items takes the master
  password, and also the Secret Key if the thief does not have that file. Whoever has
  the whole data directory has it, so then the master password, slowed down by
  Argon2id, is the only barrier. This is about the files of the vault. Swap and the
  image that hibernation writes can hold secrets that were in memory, in clear, and
  plaintext exports and clipboard histories may lie on the same disk. Encrypt the whole
  disk, swap included.
- **Other users of the same computer.** `mpass` refuses to work if they could open or
  replace its files.
- **Accidental damage, and changes that do not fit together**, such as an item that was
  replaced, swapped or removed on its own: `mpass` stops and says so. What an attacker
  can still change unnoticed is [below](#files-and-backups).

Not protected against:

- **Malware that runs as you, or as root.** It can replace `mpass` or record what you
  type.
- **Someone who can write to your files and puts back an older state.** One computer
  alone cannot tell.
- **A forgotten master password.** There is no recovery.

## How your data is protected

- **Master password:** Argon2id with a random 16-byte salt per account, 256 MiB of
  memory, 3 passes and 4 lanes. `mpass passwd` never lowers these parameters. Stored
  ones are refused below 64 MiB and 3 passes, or above 4 GiB, 20 passes and 16 lanes.
- **Secret Key:** a random 128-bit key made by `mpass init`, in the file `secret-key`.
  HKDF-SHA256 combines it with the output of Argon2id into the key that seals the
  account keys. A second key is derived for a server login later, and not used yet.
- **Account keys:** an X25519 and an Ed25519 key pair. The private keys are sealed with
  XChaCha20-Poly1305.
- **Vault keys:** random, one per vault, wrapped to the account with HPKE (X25519,
  HKDF-SHA256, ChaCha20-Poly1305). The wrap is signed, and refused unless the account
  itself signed it.
- **Items:** each has a key of its own, sealed by the vault key. The content is padded
  to one of a few sizes and sealed, bound to its vault, item and revision.
- **Vault log:** every change of a vault is a signed entry, linked to the one before by
  its hash. All rows of a vault have to match its log before anything in it is used.
- **Files:** the data directory has mode 0700 and its files 0600. `mpass` checks them,
  and the directories above, before it opens anything.
- **Questions** are asked on `/dev/tty`. No command takes a secret as an argument, from
  the environment or on standard input. Only the helper that `mpass` starts for the
  clipboard gets its value through a pipe.
- **Errors** never contain a secret. A wrong password and a wrong Secret Key give the
  same message. Only a `secret-key` file that is missing, or that cannot be a key at all
  because it is damaged or mistyped, is reported as that, before the password is asked
  for.
- **The process** turns off core dumps, and with them access to its memory by other
  programs of the same user, or does not start. It locks its memory against swapping
  only if the system sets no limit on locked memory. With a limit, which is usual,
  nothing is locked, because that would break unlocking or crash the program, and
  `mpass init` warns.
- **In memory**, passwords, notes, TOTP secrets, values of custom fields and keys are
  wiped when they are no longer needed, with the exceptions below.

## Known limits

### Files and backups

- Without any password, the database shows the number of vaults and items (deleted ones
  too), how often each was changed, its rough size, and the public keys. It does not record
  when anything was changed; the file system shows when the file last was.
- Someone who can edit the database can do the following unnoticed, because the newest
  log head is stored in the same file and is not authenticated:
  - undo the newest changes of a vault, or put a whole vault back to the state in an old
    copy;
  - remove a vault completely;
  - put back the account as it was before `mpass passwd`, so that the old password works
    again;
  - replace the whole file with an older one.

  They cannot read items or make up new ones that way.
- They can also raise the stored cost of Argon2id up to the ceiling. Unlocking then takes
  very long, fails for want of memory, or ends as if the password were wrong. Ctrl-C
  stops it.
- Replaced and deleted items can survive in freed blocks of the disk and in old backups.
  The present master password may still open them. The same goes for account keys sealed
  with an old password, which that password opens.
- `mpass passwd` seals the same account keys again; it does not replace them.
  Whoever has an older copy of the data directory (which holds the Secret Key),
  or old sealed keys left on the disk and the Secret Key, and also the old
  password, can open later versions of the vault as well. Make a new backup under a
  new name, check that it opens, then delete the ones you made before. If someone may
  have both, make a new vault, with a new master password, in another directory, and
  change the passwords and other secrets in the old one, such as TOTP secrets and
  recovery codes.
- A backup opens with the master password it had when it was made.
- The checks of files and directories look at owners and mode bits, not POSIX ACLs.
- An encrypted export (`mpass export --encrypted`) holds every item and has no
  Secret Key in its protection: whoever has the file can try passphrases, slowed
  down only by Argon2id. The master password is refused as its passphrase. A
  plaintext export (JSON) has no protection but its file mode, 0600. Deleting it
  does not reliably erase it from the disk.
- An export that fails, for example on a full disk, removes its file, and keys
  such as Ctrl-C do not stop it while it writes. If the program is killed or the
  power fails at that moment, a part of the file can be left.

### Importing

- `mpass import FILE` reads an encrypted export back. Whoever made the file knows
  its passphrase, so that it opens proves nothing about them, and they chose
  everything in it: a login can have the title of one of yours, but the address
  and password of someone else. Import only files you made or trust. What `mpass`
  does about it:
  - The size of the file and the numbers of vaults, items, fields and addresses
    are limited, and checked before they are built in memory. No file can ask for
    a more expensive key derivation than the one `mpass export` uses.
  - The whole file is refused for a single item with an empty title, an unnamed
    custom field, a line break anywhere but in its notes or TOTP secret, an
    invalid TOTP secret, or more than an item can hold (200 custom fields, 100
    addresses, 1 MiB), and for a vault name that `mpass vault create` would refuse
    (empty, over 256 bytes, space at either end, control or text-direction
    characters). All other text is accepted, however hostile, and escaped
    wherever it is shown.
  - Everything is imported or nothing, always as new items, and no existing item
    or vault name is changed. If the account has items, every imported vault is
    marked "(imported)". If it has none, vaults keep their names, and one called
    like an existing empty vault fills it.
  - It says how many items have a value with control characters, which could run
    commands if pasted into a terminal, and warns if there would be more than 5,000
    items, yours included.
  - It shows what would be added and asks first, and warns of imported titles that
    a command could find in place of yours. That search is limited; if it could
    not compare all titles, it says so, but it always finds equal ones, whatever
    their case and spaces. Letters that merely look alike are not noticed. An exact
    copy of one of your items differs only in its id and its vault, which `mpass
    list` shows if there are several vaults.
- Restoring an export on a new computer makes a new account with a new Secret Key.
  Only a backup of the whole data directory keeps the same account.

### Passwords

- A new master password or export passphrase needs 12 characters and is checked
  against a list of 29,951 common ones of that length. This does not measure
  strength: many weak passwords are not on the list.

### Memory

- Titles, user names, web addresses and the names of vaults and custom fields are not
  wiped from memory.
- Ctrl-C while the vault is being unlocked ends `mpass` at once. The password and any
  keys derived so far are then not wiped by `mpass`: they stay in memory that goes back
  to the system. No core dump is written.
- Some libraries leave copies on the stack that `mpass` cannot wipe:
  - `argon2`: the first blocks of each lane, and its final output.
  - `chacha20`: the HChaCha20 subkey of each message.
  - `hmac`/`hkdf` (no zeroize hooks in `hkdf`): the padded HMAC key block, the
    inner hash, and the HKDF-Expand `okm`/`prev` output blocks are left as
    stack temporaries during `kdf::derive` and `kdf::derive_export_key`. The
    returned PRK and the keyed SHA-256 states are wiped (the `sha2` `zeroize`
    feature is enabled).
    `totp_now` leaves the same kind of residue: the padded HMAC key block (the
    TOTP seed, or its hash if the seed is longer than the block) and the HMAC
    output stay on the stack.
  - The `unicode-normalization` iterator's small internal buffers used while
    NFC-normalising the master password or checking a new one.
  - The key libraries: copies made when a private key is loaded and moved.
- What is typed at a prompt also passes through the kernel's terminal buffers,
  which a program cannot wipe.
- A revealed secret, a generated password or the Secret Key is written from a
  wiped buffer, past the output buffer of the standard library. Once shown, it
  also stays in the kernel's terminal buffers, on the screen, in the terminal's
  scrollback or log, and in any file or pipe that standard output was redirected
  to (the Secret Key goes only to the terminal).

### Clipboard

- `--copy` puts a value on the clipboard, and a helper in the background clears it
  after 30 seconds, but only if it still holds that value. Time that the computer
  is suspended counts. Limits:
  - Any program of the same user can read the clipboard meanwhile, and what it or
    a paste took is not undone. With X11 forwarding (`ssh -X`), the clipboard is
    the one of the other computer.
  - The value carries the hint `x-kde-passwordManagerHint`, which asks clipboard
    managers not to keep it. One that ignores the hint keeps the value after the
    clearing, often on disk. cliphist needs version 0.5.0 or newer together with
    wl-clipboard 2.3.0 or newer to respect it. Programs that keep the clipboard
    alive after its owner has ended, such as wl-clip-persist, take a copy of their
    own; the clipboard is cleared all the same, but not their memory.
  - Only the clipboard is set, never the primary selection (middle mouse button).
    Selecting a pasted value with the mouse puts it there, and nothing clears it.
  - A value with control characters, such as one from an imported file, could run
    commands when it is pasted into a terminal. `mpass` asks before it copies one.
    Text without them can still be a command: it waits for Enter there.
  - If the helper is killed, as at logout, the value goes from the clipboard with
    it, except where another program has taken it over: there it stays.
  - Copying the same value again within the 30 seconds does not extend them. If
    something else is copied in the instant between the last check and the
    clearing, it is cleared instead. A value that is copied again in the second
    after it was cleared may be cleared at once.
  - The library that talks to the display server (`arboard`) keeps copies that are
    not wiped. They go when the helper ends. Once it has started, other programs of
    the same user cannot read the helper's memory; root can.
  - File descriptors that the caller left open in `mpass` (such as `3>file` in a
    shell) stay open in the helper until it ends. It does not use them.
  - On a Wayland desktop without the data-control protocols, the X11 clipboard of
    XWayland is used. `mpass` can only check that the value is there, not that the
    desktop passes it on to Wayland programs.

### Terminal and arguments

- Item titles, vault names and search words given as arguments are visible to other users
  while the command runs, and stay in the history of your shell. Use the start of an id
  in place of a title: it reveals nothing. No argument takes a secret.
- Everything shown from a vault has control, text-direction and invisible
  characters escaped. Letters that merely look alike are not marked. In titles,
  user names and the names of vaults and fields, “ and ” are escaped too, as are
  spaces at the ends and repeated ones, so that they cannot imitate columns.
  Where several items or vaults are listed on a terminal, each line is cut to its
  width, so that none can wrap and draw what looks like another. If the terminal
  could show a line wider than `mpass` expects, it is also told not to wrap it,
  unless `TERM` is unset or `dumb`. That concerns long lines with characters other than
  plain and accented Latin letters, such as ’, –, €, Greek, Cyrillic, East Asian letters
  or emoji, and every line if the terminal does not report its width. Ctrl-C while such
  a line is being shown, or soon after, can leave the terminal so that it cuts long lines
  off instead of wrapping them. The next question of `mpass` ends that, as do `mpass gen`
  and the command `reset`. `mpass` cannot prevent wrapping if the window is made narrower
  afterwards, or if the terminal reports more columns than it has. Output to a file or a pipe
  is not cut: a pager that wraps lines can still show the rest of one as a line of its
  own.
- Control characters inside pasted text act as if they had been typed: Ctrl-D ends
  notes, Ctrl-C cancels, and the rest of the paste can then go to whatever reads
  the terminal next, such as the shell. Many terminals filter them; `mpass`
  cannot tell them from keys.
- What is typed while the vault is being unlocked is neither shown nor used.
- A signal sent by another program (`kill`) during a password prompt, or while the
  vault is being unlocked, ends `mpass` at once and can leave the terminal's echo off;
  `stty sane` turns it on again. Ctrl-C is handled and restores it.
- If something else turns the echo on during a password prompt, for example a
  shell that resumes a stopped `mpass`, it is turned off again within about
  0.2 seconds. What is typed in between is shown.
- Two programs that prompt on the same terminal at once, such as two `mpass`
  commands, get in each other's way. Either may receive what was meant for the
  other. Whichever ends first restores the settings it found, so the echo can
  come back for about 0.2 seconds during the other's prompt, or stay off after
  both. Run one at a time per terminal.

## How it was reviewed

Two AI agents, one for security and one for correctness, reviewed every commit that
changes code before it was published. Seven early commits that only change documents
(f2f94fc, d77c1d7, 68992ac, fc22af1, 0dde188, ab20d18 and 4f85058) were published with
one review or none; the design and the plan were reviewed in full afterwards. The
`Reviewed-by` lines in the commit messages were written by the same process. They are no
proof by themselves.

## Reporting a vulnerability

Report it privately, through the repository's Security tab, "Report a vulnerability". Do
not describe it in a public issue. If that button is missing, open an issue that says
only that you want to report a security problem, without any detail.

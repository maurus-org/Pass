# Security

Threat model summary for Maurus Pass. The full design is in
[the spec](docs/superpowers/specs/2026-12-23-maurus-pass-design.md) (sections
3, 7 and 9a). This describes the intended design; the code is being built and
does not provide these protections yet.

## Goals

- End-to-end encryption: a server stores only ciphertext. A full dump of its
  database and disk reveals no secret, item title or username.
- One Rust crypto/core library shared by all clients, so the crypto is written
  and reviewed once.
- Organizations, roles and permissions are part of the data format from the
  start.
- Every commit is reviewed by two independent reviewer agents before it lands.

## Non-goals (for now)

- Multi-tenant hosting of many orgs on one server.
- Account recovery after a forgotten master password.
- Windows and macOS clients.
- A browser extension.

## Failures we treat as fatal

- Home-made cryptographic primitives or constructions where a standard exists.
- Secrets in logs, process arguments, environment variables, swap (where
  avoidable), core dumps, or left on the clipboard.
- A server that can read vault contents, or silently grant itself or anyone
  else access.
- Copying GPL code from Proton into this repository.

## Cryptography and key hierarchy

- **Master password:** Argon2id with a random 16-byte salt per account
  (default m = 256 MiB, t = 3, p = 4). Stored parameters can only be raised; a
  floor (m >= 64 MiB, t >= 3) and a ceiling (m <= 4 GiB, t <= 20,
  p <= 16) are enforced on read.
- **Secret Key:** a random 128-bit key generated at `mpass init`, kept only on
  the user's devices (file `secret-key`, mode 0600) and never sent to a
  server. The Argon2id output is combined with it through HKDF-SHA256 into a
  key-encryption key (`kek`) and a separate `auth_key` reserved for server
  login. A server dump alone gives nothing to guess passwords against.
  Losing the Secret Key and every device means losing the account.
- **Account identity:** X25519 and Ed25519 key pairs, private keys sealed with
  `kek` using XChaCha20-Poly1305.
- **Vault keys:** random, versioned, wrapped per member with HPKE (X25519,
  HKDF-SHA256, ChaCha20-Poly1305); every wrap is signed by the granter, and clients reject wraps whose signer
  lacked Manage on the vault.
- **Items:** each has its own key sealed by the vault key. Content is padded
  and sealed with associated data binding it to its vault, item and revision.
  Revisions are signed, and clients reject revisions whose author lacked
  Write. A signed, hash-chained vault log detects withheld,
  deleted, reordered or rolled-back items.
- **Org trust (server phase):** member keys, roles and grants are signed
  entries in a hash-chained org log rooted in an org signing key that members
  verify out of band. The server relays these records but cannot forge them.
  Clients compare org-log heads to detect forked views.
- **Recovery:** none by default. An optional org recovery key may be designed
  later and would be off by default.

## Memory and process hygiene

- Secrets are held in zeroizing wrappers and wiped on drop.
- Core dumps and same-user ptrace are disabled at startup. All memory is locked
  against swapping, but only if the system sets no limit on locked memory. With
  a limit (the usual default) nothing is locked, because that would break
  unlocking or crash the program, and `mpass init` warns.
- The master password is read from `/dev/tty` without echo, never from
  arguments or the environment, and never logged.
- Errors never include secret material, and decryption failures do not say
  which check failed.

## Known limitations

- After a master password change, the old sealed account keys may persist in
  the database's write-ahead log or in freed disk blocks. They remain protected
  by the old password and the Secret Key.
- `mpass passwd` seals the same account keys again; it does not replace them.
  Whoever has an older copy of the data directory (which holds the Secret Key),
  or old sealed keys left on the disk and the Secret Key, and also the old
  password, can open later versions of the vault as well. Make a new backup, then
  delete the ones you made before. If someone may have both, make a new vault in a
  new directory and change the passwords and other secrets in the old one, such as
  TOTP secrets and recovery codes.
- The data directory checks look at owners and mode bits, not POSIX ACLs.
- Someone able to edit the whole database can remove a vault completely (all its
  rows in every table) or restore an older copy of the file. The newest log head
  is stored in the same file and is not authenticated, so single-device Phase 1
  cannot detect that. Editing or removing only some of the rows is detected.

- Memory wiping is best-effort. Some upstream crates leave transient stack
  copies that we cannot wipe, for example the per-nonce HChaCha20 subkey in
  `chacha20`. Core dumps are disabled, and memory is locked where the system sets
  no limit on it, to keep them off the disk.
  Other known residues:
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
  - What is typed at a prompt also passes through the kernel's terminal buffers,
    which a program cannot wipe.
- A revealed secret, a generated password or the Secret Key is written from a
  wiped buffer, past the output buffer of the standard library. Once shown, it
  also stays in the kernel's terminal buffers, on the screen, in the terminal's
  scrollback or log, and in any file or pipe that standard output was redirected
  to (the Secret Key goes only to the terminal).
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
- Other users can see the arguments of a running command. No argument takes a
  secret, but item titles, vault names and search words given as arguments are
  visible. An id prefix in place of a title reveals nothing.
- Everything shown from a vault has control, text-direction and invisible
  characters escaped. Letters that merely look alike are not marked. In titles,
  user names and the names of vaults and fields, “ and ” are escaped too, as are
  spaces at the ends and repeated ones, so that they cannot imitate columns.
  Where several items or vaults are listed on a terminal, each line is cut to its
  width, so that none can wrap and draw what looks like another. If the terminal
  could show a line wider than `mpass` expects, it is also told not to wrap it,
  unless `TERM` is unset or `dumb`. That concerns long lines with, for example,
  East Asian letters or emoji. Ctrl-C while such a line is being shown can leave the
  terminal so that it cuts long lines off instead of wrapping them. The next question
  of `mpass` ends that, and so does the command `reset`. `mpass` cannot prevent
  wrapping if the window is made narrower afterwards. Output to a file or a pipe
  is not cut: a pager that wraps lines can still show the rest of one as a line of its
  own.
- Control characters inside pasted text act as if they had been typed: Ctrl-D ends
  notes, Ctrl-C cancels, and the rest of the paste can then go to whatever reads
  the terminal next, such as the shell. Many terminals filter them; `mpass`
  cannot tell them from keys.
- A signal sent by another program (`kill`) during a password prompt ends `mpass`
  at once and can leave the terminal's echo off; `stty sane` turns it on again.
  Ctrl-C is handled and restores it.
- If something else turns the echo on during a password prompt, for example a
  shell that resumes a stopped `mpass`, it is turned off again within about
  0.2 seconds. What is typed in between is shown.
- Two programs that prompt on the same terminal at once, such as two `mpass`
  commands, get in each other's way. Either may receive what was meant for the
  other. Whichever ends first restores the settings it found, so the echo can
  come back for about 0.2 seconds during the other's prompt, or stay off after
  both. Run one at a time per terminal.
- An encrypted export (`mpass export --encrypted`) holds every item and has no
  Secret Key in its protection: whoever has the file can try passphrases, slowed
  down only by Argon2id. The master password is refused as its passphrase. A
  plaintext export (JSON) has no protection but its file mode, 0600. Deleting it
  does not reliably erase it from the disk.
- An export that fails, for example on a full disk, removes its file, and keys
  such as Ctrl-C do not stop it while it writes. If the program is killed or the
  power fails at that moment, a part of the file can be left.
- An export wipes its buffers and all passwords, notes, TOTP secrets and field
  values from memory. As in every other command, titles, user names, addresses
  and the names of fields and vaults are not wiped.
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
  - It shows what would be added and asks first, and warns of imported titles that
    a command could find in place of yours. That search is limited; if it could
    not compare all titles, it says so, but it always finds equal ones, whatever
    their case and spaces. Letters
    that merely look alike are not noticed. An exact copy of one of your items
    differs only in its id and its vault, which `mpass list` shows if there are
    several vaults.
- An import wipes the content of the file, passwords, notes, TOTP secrets and field
  values from memory. Vault names, titles and user names, as well as addresses and
  field names, are not wiped after decoding.
- Restoring an export on a new computer makes a new account with a new Secret Key.
  Only a backup of the whole data directory keeps the same account.
- A new master password or export passphrase needs 12 characters and is checked
  against a list of 29,951 common ones of that length. This does not measure
  strength: many weak passwords are not on the list.

## Local threat model (Phase 1)

- **In scope:** theft of the disk or the database file; other users on the same
  machine. A thief of the whole disk also gets the Secret Key file, so the
  master password (with Argon2id) remains the barrier.
- **Out of scope:** malware running as the same user. It can replace the
  `mpass` binary or log keystrokes, so file-level rollback protection would not
  stop it.

## Reporting a vulnerability

Report privately to the maurus-org maintainers through GitHub private
vulnerability reporting (the repository's Security tab, "Report a
vulnerability") or a security advisory. Do not open a public issue.

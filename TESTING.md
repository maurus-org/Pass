# Testing `mpass`

How to install `mpass`, every command it has, and a list of things to try. You need
about 30 minutes and a Linux computer with a desktop. For daily use, see the
[README](README.md).

**Use invented data only.** This software is new, and no independent expert has
audited it. Do not enter a password that you really use, not even as the master
password. If you already have a real `mpass` vault, **never type its master password
during the test**.

## 1. Install

If you already use an `mpass` in `~/.local/bin`, this replaces it.

You need git, a C compiler such as `gcc`, and [Rust through rustup](https://rustup.rs).

```sh
git clone -b main https://github.com/maurus-org/Pass maurus-pass
cd maurus-pass
cargo build --release --locked -p mpass
install -Dm755 target/release/mpass ~/.local/bin/mpass
mpass --version
```

The last command answers `mpass 0.1.0`. If it is not found, `~/.local/bin` is not in
your `PATH`.

To test a newer version later, run `git pull` in that directory, then the `cargo build`
and `install` commands again.

## 2. Use a separate test vault

Run this in **every terminal** that you test in, also in each new one that you open
during the test:

```sh
export MPASS_DATA_DIR="$HOME/mpass-test"
```

All test data then goes into `~/mpass-test`, and a vault that you may already have is
not touched. If `~/mpass-test` or `~/mpass-test-backup` already exists and holds
something else, choose other names, here and in all later steps.

**If you forget this step**, `mpass` uses its normal directory:

- without a vault there, it says `No vault in ... yet` and names that directory;
- with a real vault there, it asks for the master password of that one, and refuses
  your test password with `wrong master password or Secret Key`.

This shows whether the step was done; it has to answer with the test directory:

```sh
echo "$MPASS_DATA_DIR"
```

## 3. All commands

Every command that opens the vault asks for the master password. What you type at a
password question is not shown.

| Command | What it does |
|---|---|
| `mpass init` | Create your account and a first vault, "Personal" |
| `mpass emergency-kit` | Show your Secret Key again |
| `mpass add login` | Add a login. `--generate` makes the password, `--vault VAULT` chooses the vault |
| `mpass add note` | Add a note. Also takes `--vault VAULT` |
| `mpass list` | List all items |
| `mpass list TEXT` | Only items with TEXT in the title, user name or address |
| `mpass list --vault VAULT` | Only items of one vault |
| `mpass show ITEM` | Show an item, with its secrets masked |
| `mpass show ITEM --reveal` | Show it with its secrets |
| `mpass get ITEM --copy` | Copy the password, and clear the clipboard after 30 seconds |
| `mpass get ITEM FIELD --copy` | The same for `username`, `url`, `totp` or a field of your own |
| `mpass totp ITEM` | Show the current one-time code. `--copy` copies it instead |
| `mpass edit ITEM` | Change an item. Enter alone keeps what is there |
| `mpass edit ITEM --generate` | Replace only the password, by a generated one. `--copy` also copies it |
| `mpass rm ITEM` | Delete an item, after asking |
| `mpass gen` | Generate a password of 20 characters, without storing it |
| `mpass gen --length N` | The same with N characters, 8 to 128 |
| `mpass gen --no-symbols` | Without symbols. Also `--no-digits` and `--no-upper` |
| `mpass gen --words [N]` | A passphrase of N words, 4 to 20. Without N, 6 |
| `mpass gen --copy` | Copy it instead of showing it |
| `mpass vault list` | List the vaults |
| `mpass vault create NAME` | Create a vault |
| `mpass vault rename VAULT NAME` | Rename one |
| `mpass vault delete VAULT` | Delete one, if it is empty |
| `mpass passwd` | Change the master password |
| `mpass export --encrypted FILE` | Write all items to an encrypted file, with a passphrase of its own |
| `mpass export --plaintext FILE` | Write all items as readable JSON |
| `mpass import FILE` | Add the items of an encrypted export |
| `mpass --help`, `mpass COMMAND --help` | More about all of this |

ITEM is a title, a part of one, or the first characters (at least 4) of the id that
`mpass list` shows. VAULT is a name or, in the same way, the start of an id. Put names
with spaces in quotes: `mpass show "Test bank"`.

This guide uses titles because they are easier to read. With a real vault, the id is the
private way: a title that you type in a command stays in the history of your shell, and
other users of the computer can see it while the command runs.

Ctrl-C cancels any question.

**Exit codes.** `echo $?` right after a command shows how it ended (`echo $status` in
fish):

| Code | Meaning |
|---|---|
| 0 | It worked |
| 1 | Cancelled, wrong use, no vault, disk full or another plain error |
| 2 | Wrong master password or Secret Key |
| 3 | No clipboard |
| 4 | The vault is damaged or was changed by something else |
| 5 | No item or vault matches, or several do |
| 6 | Another `mpass` was using or changing the vault; try again |
| 7 | The file `secret-key` is missing or damaged, or `init` was interrupted |
| 8 | No terminal to ask questions on |

## 4. What to try

Do parts A to F in this order, because later steps use what earlier ones made. Note
each step where something else happens than the guide says.

### A. First steps

| # | Do this | This should happen |
|---|---|---|
| A1 | `mpass init` | First it says `Your vault will be created in .../mpass-test`. **If it names another directory, press Ctrl-C** and see part 2. It asks for a master password twice and shows a Secret Key, then asks for the last group of five characters of that key. Write both down, but only because they are invented: of a real vault, write down only the Secret Key. A warning about memory locking is usual; it means that secrets may reach swap (see the [README](README.md#first-steps)) |
| A2 | `mpass init` again | "there is already a vault"; nothing changes |
| A3 | `mpass add login`. Title `Test bank`, user name `tester`, any invented password, address `https://bank.example`, TOTP secret `JBSWY3DPEHPK3PXP`, no notes, no field | It asks for the password twice, and shows a six-digit code after the TOTP secret |
| A4 | `mpass add login --generate`. Title `Test mail`, and Enter for the rest | It is added, and no password is asked for |
| A5 | `mpass add note`. Title `Wifi`, some lines of text, then Ctrl-D on an empty line. Add a hidden field `Pin` | It is added |
| A6 | `mpass list` | Three items, one on each line, nothing broken or overlapping |
| A7 | `mpass show bank`, then with `--reveal` | First dots in place of the secrets, then the secrets |
| A8 | `mpass list`, and type a few letters **at once** after Enter at the password | The letters do not appear, and are not in the command line afterwards. Letters typed after the list has appeared are normal |
| A9 | `mpass totp bank` | A code. The same secret in a phone app gives the same code |

### B. The clipboard

The most important part. "Paste" means Ctrl-V into a text editor.

| # | Do this | This should happen |
|---|---|---|
| B1 | `mpass get bank --copy`, then paste | The password |
| B2 | Wait 35 seconds from the copy, then paste again | Nothing |
| B3 | `mpass get bank --copy`, close the terminal at once, paste, wait 35 seconds, paste | The password, then nothing |
| B4 | **Open a new terminal and set `MPASS_DATA_DIR` again** (part 2). `mpass get bank --copy`, then copy another text. Wait 35 seconds and paste | The other text: `mpass` leaves it alone |
| B5 | `mpass get bank username --copy`, `mpass totp bank --copy`, `mpass gen --copy`, each followed by a paste | The user name, a code, a new password |
| B6 | `mpass get bank --copy`, 15 seconds later `mpass get mail --copy`. Paste 20 seconds after the second copy, and again 35 seconds after it | The password of `Test mail`, then nothing |
| B7 | `mpass get bank --copy`, and paste into a text field of a web page (not the address bar) and into other programs that you use. After 35 seconds, paste into each again | The password everywhere, then nothing anywhere |
| B8 | `mpass get bank --copy`, lock the screen for 35 seconds, unlock it, paste | Nothing |
| B9 | `mpass get bank --copy`, suspend the computer for a minute, wake it, wait a few seconds, paste | Nothing |
| B10 | `mpass get bank --copy`, log out within 30 seconds, log in again, paste | Nothing |
| B11 | If you have a clipboard history, such as `cliphist` or the one of your desktop: `mpass get bank --copy`, then look at the history. For `cliphist`: `cliphist list \| head` | The password is **not** there |

**About B11.** The history also shows other things that you copied. Do not send its
output or a picture of it: say only whether the test password was in it. With `cliphist`
older than 0.5.0 or `wl-clipboard` older than 2.3.0, it is known to be there, so the
versions matter (part 5).

### C. Changing and deleting

After B10, or in any new terminal, set `MPASS_DATA_DIR` again first (part 2).

| # | Do this | This should happen |
|---|---|---|
| C1 | `mpass edit bank`. Type two different new passwords | It says so and asks for the password again. Then type the same one twice, and Enter for the rest |
| C2 | `mpass show bank --reveal` | The new password; the rest is as before |
| C3 | `mpass edit bank --generate --copy`, answer `y`, paste | A generated password. `mpass show bank --reveal` shows the same one |
| C4 | `mpass edit bank --generate`, answer `n` | Nothing changes |
| C5 | `mpass rm wifi`, answer `n`, then again with `y` | It is still in `mpass list` after `n`, and gone after `y` |

### D. Vaults

| # | Do this | This should happen |
|---|---|---|
| D1 | `mpass vault create Work`, then `mpass add login --vault Work` with the title `Bank of work` | `mpass list` now also shows the vault of each item |
| D2 | `mpass show bank` | "more than one match", with the ids to choose from. `mpass show ID` works, with one of them |
| D3 | `mpass vault delete Work` | Refused, because it is not empty |
| D4 | `mpass vault rename Work Office`, then `mpass vault list` | The new name |

### E. Export, backup and a new master password

| # | Do this | This should happen |
|---|---|---|
| E1 | `mpass export --encrypted ~/mpass-test.export` | It asks for a passphrase twice. Your master password is refused as passphrase |
| E2 | `mpass import ~/mpass-test.export`, answer `y` | It shows what it would add and warns of equal titles. Then `mpass list` shows copies in vaults marked "(imported)", and your own items are unchanged |
| E3 | `mpass export --plaintext ~/mpass-test.json` | It wants a whole sentence typed before it writes. The file is readable text |
| E4 | `cp -aT ~/mpass-test ~/mpass-test-backup`, then `mpass passwd` | "Your new master password is now in effect". If you do this part a second time, delete `~/mpass-test-backup` first, or the new copy gets mixed up with the old one |
| E5 | `mpass list` with the old, then with the new master password | Refused with the old one, works with the new one |
| E6 | `MPASS_DATA_DIR=~/mpass-test-backup mpass list` | The backup opens with the **old** master password |

### F. Mistakes and trouble

| # | Do this | This should happen |
|---|---|---|
| F1 | `mpass list` with a wrong master password | "Could not unlock: wrong master password or Secret Key", code 2 |
| F2 | `mpass add login`, and Ctrl-C at any question | Nothing is added, and the terminal works as usual: you see what you type |
| F3 | `mpass show nothing-like-this` | "no item matches", code 5 |
| F4 | `chmod 755 ~/mpass-test`, then `mpass list` | Refused, with the command that corrects it. Run that; then it works again |
| F5 | `mv ~/mpass-test/secret-key ~/mpass-test/secret-key.away`, then `mpass list` | It says that the file is missing and what to do, code 7. Undo it with `mv ~/mpass-test/secret-key.away ~/mpass-test/secret-key` |
| F6 | Make the window very narrow, then `mpass list` | One line for each item, cut with "…" |
| F7 | Use it as you like, and try to break it | Never a crash ("panicked"), a secret shown without `--reveal`, or a lost item |

## 5. Report the results

Please send:

- the numbers of the steps that went wrong, what you did, what you saw, and the exit code;
- anything that was confusing, even if it worked;
- the output of the commands below. Those for programs that you do not have just fail.

```sh
mpass --version
git -C ~/maurus-pass rev-parse --short HEAD    # where you cloned it
uname -r
echo "$XDG_CURRENT_DESKTOP $XDG_SESSION_TYPE $TERM"
hyprctl version
wl-paste --version
cliphist version
```

An old `cliphist` shows its help instead of a version: then ask your package manager.

**Never send** a real password, a Secret Key, an export file, or a picture of a real
vault or of a clipboard history.

### Security problems

Report these in private, **not** in a public issue:

- a password that can still be pasted after B2, B3, B6, B7, B8, B9 or B10;
- a password in a clipboard history (B11), unless the versions are the old ones named
  there;
- a secret shown without `--reveal`, or what you type at a password question;
- a vault that opens with a wrong password;
- anything else that could show secrets to someone, or let them change your data.

Use "Report a vulnerability" in the Security tab of the
[repository](https://github.com/maurus-org/Pass). If that button is missing, tell the
person who asked you to test, in a private message. If nobody did, open an issue that
says only that you want to report a security problem, without any detail.

### Everything else

Other problems can go into a public
[issue](https://github.com/maurus-org/Pass/issues).

## 6. Clean up

Only do this if `~/mpass-test` holds nothing but test data. It deletes the test vault,
its backup and the two exports:

```sh
rm -r ~/mpass-test ~/mpass-test-backup
rm ~/mpass-test.export ~/mpass-test.json
```

Then **close every terminal that you tested in**. If you put the `export` line of part 2
into a start file of your shell, remove it there. Otherwise a real vault that you make
later would land in `~/mpass-test`, where the next clean-up deletes it.

If a clipboard history kept something, empty it too: `cliphist wipe` deletes the whole
history of `cliphist`. To remove the program, unless you
used `mpass` before the test: `rm ~/.local/bin/mpass`.

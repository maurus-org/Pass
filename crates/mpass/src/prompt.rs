//! Questions to the user, on the terminal only (spec §7.7).
//!
//! Everything goes through `/dev/tty`: standard input is never read, so a
//! password cannot be piped in, and a redirected standard output never
//! receives a secret.
//!
//! While a prompt waits, the terminal sends no signals for keys. Ctrl-C and
//! Ctrl-\ make the prompt return [`CliError::Cancelled`] at once. So does Ctrl-D
//! at the start of a line; after other characters it does nothing by itself, and
//! a second one cancels. Ctrl-Z does not suspend: it is taken as a control
//! character, for which the line is refused on Enter. So the terminal is always
//! restored, and the caller drops its secrets and closes the session. A signal sent from elsewhere (`kill`) still
//! ends the process at once; if that happens during a prompt without echo, the
//! echo stays off until the shell or `stty sane` turns it on.
//!
//! Something else can also change the terminal during a prompt: a shell when it
//! resumes a stopped `mpass`, or another program on the same terminal. The
//! settings are checked again right before every read and every
//! [`CHECK_INTERVAL`], and put back if they changed. What is typed in between
//! can be shown.
//!
//! What is typed is only ever held in buffers that are wiped, and that never
//! grow without wiping the old one. That is why `rpassword` is not used: its
//! string grows by plain reallocation, which leaves copies behind.

use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use maurus_core::session::MAX_ITEM_PLAINTEXT;
use maurus_core::{ExposeSecret, SecretString, Zeroizing};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use unicode_normalization::UnicodeNormalization;

use crate::error::CliError;

/// Common passwords of at least [`MIN_PASSWORD_CHARS`] characters, one a line,
/// folded as by [`fold`], sorted. See `data/README.md`.
const COMMON_PASSWORDS: &str = include_str!("../data/common_passwords.txt");
/// The shortest new password, in characters.
const MIN_PASSWORD_CHARS: usize = 12;
/// The longest line accepted, in bytes. The kernel holds at most 4095 bytes of
/// a line and silently drops the rest, so a line that long may be incomplete.
const MAX_LINE: usize = 4094;

const TTY: &str = "/dev/tty";
/// How often the terminal's settings are checked during a prompt: 200 ms.
const CHECK_INTERVAL: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 200_000_000,
};
const CTRL_C: u8 = 0x03;
const CTRL_BACKSLASH: u8 = 0x1c;

/// Asks for a secret without showing it. `label` is written as it is.
///
/// # Errors
/// [`CliError::NoTty`] without a terminal, [`CliError::Cancelled`],
/// [`CliError::Usage`] if the answer is longer than 4094 bytes, not UTF-8 or
/// has control characters (such as an arrow key), [`CliError::Io`].
pub fn prompt_secret(label: &str) -> Result<SecretString, CliError> {
    with_tty(Echo::Off, |input, output| ask_secret(input, output, label))
}

/// Asks for a new master password or export passphrase, twice, without
/// showing it.
///
/// # Errors
/// [`CliError::Usage`] if it is shorter than 12 characters, on the list of
/// common passwords, or not repeated exactly; else as [`prompt_secret`].
pub fn prompt_new_password(label: &str) -> Result<SecretString, CliError> {
    with_tty(Echo::Off, |input, output| {
        ask_new_password(input, output, label)
    })
}

/// Asks for one line that is not secret: it is shown while typed.
///
/// # Errors
/// As [`prompt_secret`].
pub fn prompt_line(label: &str) -> Result<String, CliError> {
    with_tty(Echo::On, |input, output| ask_line(input, output, label))
}

/// Asks for text of several lines, ended by a line holding only `.`. It is
/// shown while typed, because long text cannot be typed blind; the prompt
/// says so. There is no newline after the last line.
///
/// # Errors
/// [`CliError::Usage`] if the text is too long for an item; else as
/// [`prompt_secret`], except that tabs are accepted.
pub fn prompt_notes(label: &str) -> Result<Zeroizing<String>, CliError> {
    with_tty(Echo::On, |input, output| ask_notes(input, output, label))
}

/// Writes `text` to the terminal, wherever standard output goes.
///
/// # Errors
/// [`CliError::NoTty`] without a terminal, [`CliError::Io`].
pub fn print_to_tty(text: &str) -> Result<(), CliError> {
    print_to(Path::new(TTY), text)
}

fn print_to(tty: &Path, text: &str) -> Result<(), CliError> {
    // Unbuffered, so no copy is made.
    let mut tty = open_terminal(tty)?;
    tty.write_all(text.as_bytes()).map_err(|e| io_error(&e))
}

/// Opens `path` if it is a terminal. In a container or a chroot, `/dev/tty` can
/// be a plain file, which must not receive a secret.
fn open_terminal(path: &Path) -> Result<File, CliError> {
    open_terminal_with(path, OFlags::empty())
}

fn open_terminal_with(path: &Path, flags: OFlags) -> Result<File, CliError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(flags.bits().cast_signed())
        .open(path)
        .map_err(|_| CliError::NoTty)?;
    tcgetattr(&file).map_err(|_| CliError::NoTty)?;
    Ok(file)
}

/// Whether what is typed is shown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Echo {
    On,
    Off,
}

fn with_tty<T>(
    echo: Echo,
    ask: impl FnOnce(&mut WipedReader<&PromptMode<'_>>, &mut &File) -> Result<T, CliError>,
) -> Result<T, CliError> {
    let tty = open_terminal(Path::new(TTY))?;
    // Restored when this is dropped: on success, on error and on panic.
    // A descriptor of its own, because writing should wait.
    let input = open_terminal_with(Path::new(TTY), OFlags::NONBLOCK)?;
    let mode = PromptMode::set(&tty, &input, echo)?;
    ask(&mut WipedReader::new(&mode), &mut &tty)
}

/// The terminal's settings during a prompt. Reading from it keeps them in
/// place; dropping it restores the old ones.
struct PromptMode<'tty> {
    tty: &'tty File,
    /// The same terminal, opened without blocking reads.
    input: &'tty File,
    before: Termios,
    during: Termios,
}

impl<'tty> PromptMode<'tty> {
    fn set(tty: &'tty File, input: &'tty File, echo: Echo) -> Result<Self, CliError> {
        let before = tcgetattr(tty).map_err(|_| CliError::NoTty)?;
        let mut during = before.clone();
        // Enter ends the line, and the kernel edits it, whatever a program
        // that crashed may have left.
        // Characters arrive as typed, and are deleted whole, not by the byte.
        during
            .input_modes
            .insert(InputModes::ICRNL | InputModes::IUTF8);
        during
            .input_modes
            .remove(InputModes::IGNCR | InputModes::INLCR | InputModes::ISTRIP | InputModes::IUCLC);
        // IEXTEN is needed for VEOL2.
        during
            .local_modes
            .insert(LocalModes::ICANON | LocalModes::IEXTEN);
        during.local_modes.set(LocalModes::ECHO, echo == Echo::On);
        // Keys send no signals. Instead those for interrupt and quit end the
        // line, so that they are seen at once.
        during
            .local_modes
            .remove(LocalModes::ISIG | LocalModes::ECHONL);
        during.special_codes[SpecialCodeIndex::VEOL] = CTRL_C;
        during.special_codes[SpecialCodeIndex::VEOL2] = CTRL_BACKSLASH;

        // Exists before the change, so that a half-made one is undone.
        let mode = Self {
            tty,
            input,
            before,
            during,
        };
        // `Flush` drops what was typed before the prompt: it was shown, and
        // was not meant as an answer.
        tcsetattr(tty, OptionalActions::Flush, &mode.during).map_err(|e| io_error(&e.into()))?;
        // Success may mean that only some of the changes were made.
        if !mode.in_effect().map_err(|e| io_error(&e))? {
            return Err(CliError::Io("cannot set up the terminal".to_owned()));
        }
        Ok(mode)
    }

    /// Whether the terminal has every setting that matters.
    fn in_effect(&self) -> io::Result<bool> {
        let input = InputModes::ICRNL
            | InputModes::IUTF8
            | InputModes::IGNCR
            | InputModes::INLCR
            | InputModes::ISTRIP
            | InputModes::IUCLC;
        let local = LocalModes::ICANON
            | LocalModes::IEXTEN
            | LocalModes::ECHO
            | LocalModes::ECHONL
            | LocalModes::ISIG;
        let now = tcgetattr(self.tty)?;
        Ok(now.input_modes & input == self.during.input_modes & input
            && now.local_modes & local == self.during.local_modes & local
            && [SpecialCodeIndex::VEOL, SpecialCodeIndex::VEOL2]
                .into_iter()
                .all(|code| now.special_codes[code] == self.during.special_codes[code]))
    }

    /// Puts the settings back if something else changed them.
    fn hold(&self) -> io::Result<()> {
        if self.in_effect()? {
            return Ok(());
        }
        // Not `Flush`: losing the start of a secret unnoticed would be worse.
        tcsetattr(self.tty, OptionalActions::Now, &self.during)?;
        if self.in_effect()? {
            Ok(())
        } else {
            Err(io::Error::other("cannot set up the terminal"))
        }
    }
}

impl Read for &PromptMode<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            self.hold()?;
            let mut tty = [PollFd::new(self.input, PollFlags::IN)];
            match poll(&mut tty, Some(&CHECK_INTERVAL)) {
                Ok(0) | Err(Errno::INTR) => {}
                Ok(_) => {
                    self.hold()?;
                    let mut input = self.input;
                    match input.read(out) {
                        // Another program on the terminal was faster. A read
                        // that waited here would stop the checks.
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                        done => return done,
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for PromptMode<'_> {
    fn drop(&mut self) {
        // `Flush` drops the rest of a pasted text, which would otherwise be
        // shown, and run as a command by the shell.
        let _ = tcsetattr(self.tty, OptionalActions::Flush, &self.before);
    }
}

/// A buffered reader that wipes its buffer when dropped.
/// [`std::io::BufReader`] does not.
struct WipedReader<R> {
    inner: R,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
}

impl<R: Read> WipedReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            // Never grows.
            buffer: Zeroizing::new(vec![0; 4096]),
            start: 0,
            end: 0,
        }
    }
}

impl<R: Read> Read for WipedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(out)?;
        self.consume(n);
        Ok(n)
    }
}

impl<R: Read> BufRead for WipedReader<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.end = self.inner.read(&mut self.buffer)?;
        }
        Ok(&self.buffer[self.start..self.end])
    }

    fn consume(&mut self, amount: usize) {
        self.start = (self.start + amount).min(self.end);
    }
}

/// Reads up to and including the next newline, which is left out. A line that
/// does not end in one is never returned.
fn read_line(input: &mut impl BufRead) -> Result<Zeroizing<Vec<u8>>, CliError> {
    // Room for the longest line, so it never grows.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    let mut too_long = false;
    loop {
        let bytes = match input.fill_buf() {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            // The terminal has hung up.
            Err(error) if Errno::from_io_error(&error) == Some(Errno::IO) => {
                return Err(CliError::Cancelled);
            }
            Err(error) => return Err(io_error(&error)),
        };
        if bytes.is_empty() {
            // Ctrl-D, or a hang-up during the read itself.
            return Err(CliError::Cancelled);
        }
        let special = |byte: &u8| matches!(*byte, b'\n' | CTRL_C | CTRL_BACKSLASH);
        let found = bytes.iter().position(special);
        let part = &bytes[..found.unwrap_or(bytes.len())];
        if part.len() > MAX_LINE - line.len() {
            // Read on to the end, so that the rest is not taken for the next
            // answer.
            too_long = true;
        }
        if !too_long {
            line.extend_from_slice(part);
        }
        let cancelled = found.is_some_and(|at| bytes[at] != b'\n');
        let used = found.map_or(bytes.len(), |at| at + 1);
        input.consume(used);
        if cancelled {
            return Err(CliError::Cancelled);
        }
        if found.is_some() {
            break;
        }
    }
    if too_long {
        return Err(CliError::Usage(format!(
            "the line is too long: at most {MAX_LINE} bytes can be typed or pasted"
        )));
    }
    Ok(line)
}

/// The line as text without control characters, apart from those `allowed`.
/// Refuses it otherwise: dropping them silently would change a secret.
fn as_text<'a>(line: &'a [u8], allowed: &[char]) -> Result<&'a str, CliError> {
    let text = std::str::from_utf8(line)
        .map_err(|_| CliError::Usage("the input is not valid UTF-8 text".to_owned()))?;
    if text
        .chars()
        .any(|c| c.is_control() && !allowed.contains(&c))
    {
        return Err(CliError::Usage(
            "the input holds a control character, for example from an arrow key: \
             try again"
                .to_owned(),
        ));
    }
    Ok(text)
}

fn show(output: &mut impl Write, text: &str) -> Result<(), CliError> {
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|error| io_error(&error))
}

fn ask_secret(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
) -> Result<SecretString, CliError> {
    show(output, label)?;
    let line = read_line(input);
    // Enter was not echoed.
    let shown = show(output, "\n");
    // After a hang-up both fail; the reason is that of the read.
    let line = line?;
    shown?;
    // One copy, allocated at its exact size: converting from a `String` with
    // spare capacity could leave another behind.
    Ok(SecretString::from(as_text(&line, &[])?))
}

fn ask_new_password(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
) -> Result<SecretString, CliError> {
    let password = ask_secret(input, output, label)?;
    let text = password.expose_secret();
    // Counted as the key derivation sees it.
    if text.nfc().count() < MIN_PASSWORD_CHARS {
        return Err(CliError::Usage(format!(
            "too short: use at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    if is_common(text) {
        return Err(CliError::Usage(
            "this is a commonly used password: choose another one".to_owned(),
        ));
    }
    let again = ask_secret(input, output, "Type it again: ")?;
    if again.expose_secret() != text {
        return Err(CliError::Usage("the two entries do not match".to_owned()));
    }
    Ok(password)
}

/// Whether the password is on the bundled list, whatever its case and Unicode
/// normalisation.
fn is_common(password: &str) -> bool {
    let folded = fold(password);
    COMMON_PASSWORDS.lines().any(|common| common == *folded)
}

/// NFC, then each character in lower case, as in the list. Kept in a wiped
/// buffer.
fn fold(password: &str) -> Zeroizing<String> {
    // Enough for nearly everything; `push_wiped` covers the rest.
    let mut folded = Zeroizing::new(String::with_capacity(3 * password.len()));
    for c in password.nfc().flat_map(char::to_lowercase) {
        push_wiped(&mut folded, c.encode_utf8(&mut [0; 4]));
    }
    folded
}

fn ask_line(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
) -> Result<String, CliError> {
    show(output, label)?;
    let line = read_shown_line(input, output)?;
    Ok(as_text(&line, &[])?.to_owned())
}

/// Reads a line that the terminal echoes, with its newline unless cancelled.
fn read_shown_line(
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let line = read_line(input);
    if line == Err(CliError::Cancelled) {
        // Best effort: the terminal may be gone.
        let _ = show(output, "\n");
    }
    line
}

fn ask_notes(
    input: &mut impl BufRead,
    output: &mut impl Write,
    label: &str,
) -> Result<Zeroizing<String>, CliError> {
    show(output, label)?;
    show(
        output,
        "\n(This is shown on the screen as you type. End with a line holding only a dot: .)\n",
    )?;
    let mut notes = Zeroizing::new(String::new());
    let mut first = true;
    loop {
        let line = read_shown_line(input, output)?;
        let line = as_text(&line, &['\t'])?;
        if line == "." {
            return Ok(notes);
        }
        if !first {
            push_wiped(&mut notes, "\n");
        }
        first = false;
        push_wiped(&mut notes, line);
        if notes.len() > MAX_ITEM_PLAINTEXT {
            return Err(CliError::Usage("the text is too long".to_owned()));
        }
    }
}

/// Appends to a secret string. If it has to grow, the old buffer is wiped.
fn push_wiped(text: &mut Zeroizing<String>, more: &str) {
    let needed = text.len() + more.len();
    if needed > text.capacity() {
        let mut bigger = Zeroizing::new(String::with_capacity(needed.max(2 * text.capacity())));
        bigger.push_str(text);
        *text = bigger;
    }
    text.push_str(more);
}

/// Only the kind: it never holds what was typed.
fn io_error(error: &io::Error) -> CliError {
    CliError::Io(error.kind().to_string())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use maurus_core::ExposeSecret;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::test_child::{self, OnTty};

    const GOOD: &str = "correct horse battery";

    fn new_password(typed: &str) -> (Result<String, CliError>, String) {
        let mut shown = Vec::new();
        let result = ask_new_password(&mut Cursor::new(typed), &mut shown, "New password: ")
            .map(|secret| secret.expose_secret().to_owned());
        (result, String::from_utf8(shown).unwrap())
    }

    fn usage<T: std::fmt::Debug>(result: Result<T, CliError>) -> String {
        match result {
            Err(CliError::Usage(message)) => message,
            other => panic!("expected a usage error, got {other:?}"),
        }
    }

    fn secret(typed: &[u8]) -> Result<String, CliError> {
        ask_secret(&mut Cursor::new(typed), &mut Vec::new(), "Password: ")
            .map(|secret| secret.expose_secret().to_owned())
    }

    #[test]
    fn new_password_accepts_a_good_one() {
        let (result, shown) = new_password(&format!("{GOOD}\n{GOOD}\n"));
        assert_eq!(result.unwrap(), GOOD);
        assert!(shown.starts_with("New password: "), "{shown}");
        assert!(!shown.contains(GOOD));
    }

    #[test]
    fn new_password_rejects_short() {
        for short in ["", "x", "elevenchars"] {
            let message = usage(new_password(&format!("{short}\n{short}\n")).0);
            assert!(message.contains("at least 12"), "{message}");
        }
        // Characters count, not bytes, and as the key derivation sees them:
        // a letter and its combining accent are one.
        let eleven = "e\u{301}".repeat(11);
        usage(new_password(&format!("{eleven}\n{eleven}\n")).0);
        let twelve = "e\u{301}".repeat(12);
        new_password(&format!("{twelve}\n{twelve}\n")).0.unwrap();
    }

    #[test]
    fn new_password_rejects_common() {
        for common in ["password1234", "PassWord1234", "QWERTYqwerty"] {
            let message = usage(new_password(&format!("{common}\n{common}\n")).0);
            assert!(message.contains("commonly used"), "{message}");
            assert!(!message.contains(common), "{message}");
        }
    }

    #[test]
    fn new_password_rejects_mismatch() {
        let message = usage(new_password(&format!("{GOOD}\n{GOOD}x\n")).0);
        assert!(message.contains("do not match"), "{message}");
    }

    #[test]
    fn common_list_is_the_published_one() {
        let hash: String = Sha256::digest(COMMON_PASSWORDS.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hash,
            "0d75be02a919695eaf6bfcd5efa477d5ed5bb222c17b8a70870135044f3e3815"
        );
    }

    /// Every entry can match: it is long enough and folded as an answer is.
    #[test]
    fn every_common_password_can_match() {
        let entries: Vec<_> = COMMON_PASSWORDS.lines().collect();
        assert_eq!(entries.len(), 29_951);
        assert!(entries.is_sorted_by(|a, b| a < b));
        for entry in entries {
            assert!(entry.nfc().count() >= MIN_PASSWORD_CHARS, "{entry}");
            assert_eq!(*fold(entry), entry);
            assert!(as_text(entry.as_bytes(), &[]).is_ok(), "{entry}");
        }
    }

    #[test]
    fn common_comparison_ignores_case_and_normalisation() {
        // The few entries beyond ASCII are garbled, so the folding itself is
        // tested for them.
        assert_eq!(*fold("CONTRASEN\u{303}A"), "contrase\u{f1}a");
        assert_eq!(*fold("contrase\u{f1}a"), "contrase\u{f1}a");
        assert!(is_common("PassWord1234"));
        assert!(!is_common("password12345678x"));
        assert!(!is_common("mypassword1234\nmypassword12345"));
        assert!(!is_common(""));
    }

    #[test]
    fn secret_is_read_exactly() {
        assert_eq!(secret(b"  a b \n").unwrap(), "  a b ");
        assert_eq!(secret("p\u{e4}ss\n".as_bytes()).unwrap(), "p\u{e4}ss");
        assert_eq!(secret(b"\n").unwrap(), "");
        let longest = "x".repeat(MAX_LINE);
        assert_eq!(secret(format!("{longest}\n").as_bytes()).unwrap(), longest);
    }

    #[test]
    fn secret_never_comes_from_an_unfinished_line() {
        assert_eq!(secret(b""), Err(CliError::Cancelled));
        assert_eq!(secret(b"half"), Err(CliError::Cancelled));
        assert_eq!(secret(b"half\x03"), Err(CliError::Cancelled));
        assert_eq!(secret(b"half\x1c more\n"), Err(CliError::Cancelled));
    }

    #[test]
    fn bad_secrets_are_refused_without_repeating_them() {
        let too_long = format!("{}\n", "x".repeat(MAX_LINE + 1));
        for bad in [
            too_long.as_bytes(),
            b"zq7\x1b[A\n",
            b"zq7\t\n",
            b"zq7\r\n",
            b"zq7\0\n",
            b"zq7\xff\n",
        ] {
            let message = usage(secret(bad));
            assert!(
                !message.contains("zq7") && !message.contains("xxx"),
                "{message}"
            );
        }
    }

    #[test]
    fn refused_line_does_not_run_into_the_next() {
        let typed = format!("{}\nsecond\n", "x".repeat(MAX_LINE * 3));
        let mut input = WipedReader::new(typed.as_bytes());
        usage(ask_secret(&mut input, &mut Vec::new(), ""));
        let second = ask_secret(&mut input, &mut Vec::new(), "").unwrap();
        assert_eq!(second.expose_secret(), "second");
    }

    #[test]
    fn notes_end_with_a_dot() {
        let ask = |typed: &str| {
            let mut shown = Vec::new();
            let notes = ask_notes(&mut Cursor::new(typed), &mut shown, "Notes:");
            (notes, String::from_utf8(shown).unwrap())
        };
        let (notes, shown) = ask("one\n\n\ttwo .\n..\n.\nafter\n");
        assert_eq!(*notes.unwrap(), "one\n\n\ttwo .\n..");
        // It says that it echoes, and how to stop.
        assert!(shown.contains("Notes:"), "{shown}");
        assert!(shown.contains("shown"), "{shown}");
        assert!(shown.contains('.'), "{shown}");
        assert_eq!(*ask(".\n").0.unwrap(), "");
        assert_eq!(ask("one\n").0, Err(CliError::Cancelled));
        assert_eq!(ask("one\n\x03").0, Err(CliError::Cancelled));
        // Nothing is cut short silently.
        usage(ask(&format!("{}\n.\n", "x".repeat(MAX_LINE + 1))).0);
        let line = format!("{}\n", "x".repeat(1023));
        let most = line.repeat(MAX_ITEM_PLAINTEXT / 1024);
        assert_eq!(ask(&format!("{most}.\n")).0.unwrap().len(), most.len() - 1);
        usage(ask(&format!("{most}{line}.\n")).0);
    }

    #[test]
    fn wiped_reader_reads_everything_in_small_pieces() {
        let typed = "a\nb\n".repeat(5000);
        let mut input = WipedReader::new(typed.as_bytes());
        for _ in 0..5000 {
            assert_eq!(ask_line(&mut input, &mut Vec::new(), "").unwrap(), "a");
            assert_eq!(ask_line(&mut input, &mut Vec::new(), "").unwrap(), "b");
        }
        assert_eq!(
            ask_line(&mut input, &mut Vec::new(), ""),
            Err(CliError::Cancelled)
        );
    }

    // On a real terminal.

    #[test]
    fn secret_prompt_hides_the_answer_and_restores_echo() {
        let name = "prompt::tests::secret_prompt_hides_the_answer_and_restores_echo";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let secret = prompt_secret("Password: ").unwrap();
            assert_eq!(secret.expose_secret(), "hunter2 \u{e4}");
            assert_eq!(prompt_line("Name: ").unwrap(), "visible");
            print_to_tty("for the terminal\n").unwrap();
            return;
        }
        let mut tty = OnTty::start(name);
        assert!(tty.echoes());
        tty.wait_for("Password: ", 1);
        assert!(!tty.echoes());
        // The terminal still edits the line: \x7f deletes the x.
        tty.type_in("hunter2 x\x7f\u{e4}\n".as_bytes());
        tty.wait_for("Name: ", 1);
        assert!(tty.echoes());
        tty.type_in(b"visible\n");
        let shown = tty.finish();
        assert!(!shown.contains("hunter"), "{shown}");
        assert!(shown.contains("visible"), "{shown}");
        assert!(shown.contains("for the terminal"), "{shown}");
    }

    #[test]
    fn new_password_is_never_shown() {
        let name = "prompt::tests::new_password_is_never_shown";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let secret = prompt_new_password("New password: ").unwrap();
            assert_eq!(secret.expose_secret(), GOOD);
            return;
        }
        let mut tty = OnTty::start(name);
        tty.wait_for("New password: ", 1);
        tty.type_in(format!("{GOOD}\n").as_bytes());
        tty.wait_for("again: ", 1);
        assert!(!tty.echoes());
        tty.type_in(format!("{GOOD}\n").as_bytes());
        assert!(!tty.finish().contains(GOOD));
    }

    /// Ctrl-C, Ctrl-\, Ctrl-D and bad input all come back as errors, with the
    /// terminal restored (which `finish` checks).
    #[test]
    fn echo_is_restored_on_every_error() {
        let name = "prompt::tests::echo_is_restored_on_every_error";
        if test_child::is_child() {
            let tty = test_child::attach_tty();
            let modes = || tcgetattr(&tty).unwrap().local_modes;
            let before = modes();
            assert!(before.contains(LocalModes::ECHO | LocalModes::ISIG));
            for _ in 0..3 {
                assert_eq!(prompt_secret("Secret: ").err(), Some(CliError::Cancelled));
                assert_eq!(modes(), before);
            }
            usage(prompt_secret("Secret: "));
            assert_eq!(modes(), before);
            assert_eq!(prompt_notes("Notes:"), Err(CliError::Cancelled));
            return;
        }
        let mut tty = OnTty::start(name);
        // No Enter after them: they act at once.
        for (n, keys) in [b"half\x03", b"half\x1c" as &[u8], b"\x04"]
            .iter()
            .enumerate()
        {
            tty.wait_for("Secret: ", n + 1);
            assert!(!tty.echoes());
            tty.type_in(keys);
        }
        tty.wait_for("Secret: ", 4);
        tty.type_in(b"bad\xff\n");
        tty.wait_for("Notes:", 1);
        tty.type_in(b"line\n\x03");
        let shown = tty.finish();
        assert!(!shown.contains("half"), "{shown}");
        assert!(!shown.contains("bad"), "{shown}");
    }

    /// The kernel drops what does not fit in a line. It must not be possible
    /// to end up with a shortened secret.
    #[test]
    fn overlong_terminal_line_is_refused() {
        let name = "prompt::tests::overlong_terminal_line_is_refused";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let longest = prompt_secret("Secret: ").unwrap();
            assert_eq!(longest.expose_secret().len(), MAX_LINE);
            usage(prompt_secret("Secret: "));
            usage(prompt_secret("Secret: "));
            return;
        }
        let mut tty = OnTty::start(name);
        for (n, len) in [MAX_LINE, MAX_LINE + 1, 3 * MAX_LINE]
            .into_iter()
            .enumerate()
        {
            tty.wait_for("Secret: ", n + 1);
            tty.type_in(&vec![b'x'; len]);
            tty.type_in(b"\n");
        }
        tty.finish();
    }

    /// A paste much larger than the terminal's buffer arrives complete.
    #[test]
    fn long_pasted_notes_arrive_complete() {
        let name = "prompt::tests::long_pasted_notes_arrive_complete";
        let text = || (0..400).map(|n| format!("{n} {}\n", "x".repeat(700)));
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let notes = prompt_notes("Notes:").unwrap();
            assert!(notes.lines().eq(text().map(|l| l.trim_end().to_owned())));
            return;
        }
        let mut tty = OnTty::start(name);
        tty.wait_for("only a dot", 1);
        tty.type_in((text().collect::<String>() + ".\n").as_bytes());
        tty.finish();
    }

    /// Whatever was typed before the prompt was echoed, so it is not taken as
    /// a secret; and what follows a cancelled one does not reach the shell.
    #[test]
    fn typing_ahead_is_discarded() {
        let name = "prompt::tests::typing_ahead_is_discarded";
        if test_child::is_child() {
            let tty = test_child::attach_tty();
            print_to_tty("ready\n").unwrap();
            // Until the early line is there.
            while rustix::io::ioctl_fionread(&tty).unwrap() == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let secret = prompt_secret("Secret: ").unwrap();
            assert_eq!(secret.expose_secret(), "real");
            assert_eq!(rustix::io::ioctl_fionread(&tty), Ok(0));
            return;
        }
        let mut tty = OnTty::start(name);
        tty.wait_for("ready", 1);
        tty.type_in(b"early\n");
        tty.wait_for("Secret: ", 1);
        tty.type_in(b"real\nrm -rf later\n");
        tty.finish();
    }

    /// A letter of two bytes is deleted as one, keeps all its bits, and capital
    /// letters stay capital, whatever the terminal was set to.
    #[test]
    fn letters_survive_odd_terminal_settings() {
        let name = "prompt::tests::letters_survive_odd_terminal_settings";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let secret = prompt_secret("Secret: ").unwrap();
            assert_eq!(secret.expose_secret(), "Q\u{e4}b");
            return;
        }
        type Prepare = fn(&mut Termios);
        let settings: [Prepare; 3] = [
            |t| t.input_modes.remove(InputModes::IUTF8),
            |t| t.input_modes.insert(InputModes::ISTRIP),
            |t| t.input_modes.insert(InputModes::IUCLC),
        ];
        for prepare in settings {
            let mut tty = OnTty::start_with(name, prepare);
            tty.wait_for("Secret: ", 1);
            tty.type_in("Q\u{e4}\u{e4}\x7fb\n".as_bytes());
            tty.finish();
        }
    }

    #[test]
    fn ctrl_backslash_cancels_whatever_the_settings() {
        let name = "prompt::tests::ctrl_backslash_cancels_whatever_the_settings";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            assert_eq!(prompt_secret("Secret: ").err(), Some(CliError::Cancelled));
            print_to_tty("cancelled").unwrap();
            return;
        }
        let mut tty = OnTty::start_with(name, |t| t.local_modes.remove(LocalModes::IEXTEN));
        tty.wait_for("Secret: ", 1);
        tty.type_in(b"half\x1c");
        tty.wait_for("cancelled", 1);
        tty.finish();
    }

    #[test]
    fn echo_turned_on_during_a_prompt_goes_off_again() {
        let name = "prompt::tests::echo_turned_on_during_a_prompt_goes_off_again";
        if test_child::is_child() {
            let _tty = test_child::attach_tty();
            let secret = prompt_secret("Secret: ").unwrap();
            // Nothing typed before is lost.
            assert_eq!(secret.expose_secret(), "hunter2");
            return;
        }
        let mut tty = OnTty::start(name);
        tty.wait_for("Secret: ", 1);
        tty.type_in(b"hun");
        tty.turn_echo_on();
        tty.wait_for_echo_off();
        tty.type_in(b"ter2\n");
        let shown = tty.finish();
        assert!(!shown.contains("ter2"), "{shown}");
    }

    /// One line wakes both prompts and only one gets it. The other must not end
    /// up in a read that waits, because then nothing checks the echo. Which one
    /// wins, and how closely, is up to the scheduler, hence the rounds.
    #[test]
    fn two_prompts_on_one_terminal_both_keep_the_echo_off() {
        const ROUNDS: usize = 20;
        let name = "prompt::tests::two_prompts_on_one_terminal_both_keep_the_echo_off";
        if test_child::is_child() {
            let tty = test_child::attach_tty();
            let before = tcgetattr(&tty).unwrap();
            for _ in 0..ROUNDS {
                // To the terminal, two threads are the same as two programs:
                // each prompt opens it anew.
                std::thread::scope(|scope| {
                    for _ in 0..2 {
                        scope.spawn(|| {
                            let secret = prompt_secret("Secret: ").unwrap();
                            assert_eq!(secret.expose_secret(), "hunter2");
                            print_to_tty("got it\n").unwrap();
                        });
                    }
                });
                // The later prompt found the echo off, and so left it off.
                tcsetattr(&tty, OptionalActions::Now, &before).unwrap();
            }
            return;
        }
        let mut tty = OnTty::start(name);
        for round in 0..ROUNDS {
            tty.wait_for("Secret: ", 2 * round + 2);
            tty.type_in(b"hunter2\n");
            tty.wait_for("got it", 2 * round + 1);
            tty.turn_echo_on();
            tty.wait_for_echo_off();
            tty.type_in(b"hunter2\n");
            tty.wait_for("got it", 2 * round + 2);
        }
        assert!(!tty.finish().contains("hunter"));
    }

    /// The terminal is gone, for reading and for writing.
    #[test]
    fn hang_up_cancels() {
        struct Gone;
        impl Read for Gone {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(Errno::IO.into())
            }
        }
        /// Takes the label and fails after it.
        struct Label(bool);
        impl Write for Label {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(Errno::IO.into());
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut input = WipedReader::new(Gone);
        let secret = ask_secret(&mut input, &mut Label(false), "Secret: ");
        assert_eq!(secret.err(), Some(CliError::Cancelled));
        let line = ask_line(&mut input, &mut Label(false), "Name: ");
        assert_eq!(line, Err(CliError::Cancelled));
    }

    #[test]
    fn terminal_is_restored_after_a_panic() {
        let name = "prompt::tests::terminal_is_restored_after_a_panic";
        if test_child::is_child() {
            let tty = test_child::attach_tty();
            let modes = || tcgetattr(&tty).unwrap().local_modes;
            let before = modes();
            let result = std::panic::catch_unwind(|| {
                with_tty(Echo::Off, |_, _| -> Result<(), CliError> {
                    assert!(!modes().contains(LocalModes::ECHO));
                    panic!("inside a prompt")
                })
            });
            assert_eq!(result.unwrap_err().downcast_ref(), Some(&"inside a prompt"));
            assert_eq!(modes(), before);
            return;
        }
        OnTty::start(name).finish();
    }

    #[test]
    fn a_file_in_place_of_the_terminal_is_not_used() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(open_terminal(file.path()).err(), Some(CliError::NoTty));
        assert_eq!(
            print_to(file.path(), "the Secret Key"),
            Err(CliError::NoTty)
        );
        assert_eq!(std::fs::read(file.path()).unwrap(), b"");
    }

    #[test]
    fn without_a_terminal_nothing_is_read_or_printed() {
        let name = "prompt::tests::without_a_terminal_nothing_is_read_or_printed";
        if test_child::is_child() {
            test_child::leave_tty();
            let no_tty = Some(CliError::NoTty);
            assert_eq!(prompt_secret("x").err(), no_tty);
            assert_eq!(prompt_new_password("x").err(), no_tty);
            assert_eq!(prompt_line("x").err(), no_tty);
            assert_eq!(prompt_notes("x").err(), no_tty);
            assert_eq!(print_to_tty("x").err(), no_tty);
            return;
        }
        test_child::run(name);
    }
}

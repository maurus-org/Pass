//! Copying a secret to the clipboard, and clearing it again (spec §9).
//!
//! On X11 and Wayland the clipboard stores nothing: whoever copied serves the
//! value to those who paste, for as long as it runs. So [`copy_with_autoclear`]
//! starts `mpass __clip-serve` in the background, hands it the secret through a
//! pipe, and returns once that helper says that the clipboard has it. The helper
//! ([`serve`]) waits, clears the clipboard if it still holds the secret, and
//! ends. If the helper is killed, or the display server ends, the value goes
//! with it.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::thread;
use std::time::{Duration, Instant};

use arboard::{Clipboard, SetExtLinux};
use maurus_core::Zeroizing;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, retry_on_intr};
use rustix::process::setsid;
use rustix::stdio::dup2_stdout;
use rustix::time::{ClockId, clock_gettime};

use crate::error::CliError;
use crate::hygiene::harden_process;

/// The name of the hidden command.
pub const SERVE: &str = "__clip-serve";
/// How long a copied value stays.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// How long the helper has to put the secret on the clipboard. A display server
/// that does not answer must not hang the program.
const SET_WITHIN: Duration = Duration::from_secs(10);
/// The part of it for finding the secret there after setting it.
const FOUND_WITHIN: Duration = Duration::from_secs(3);
/// How long the helper has to clear the clipboard. After that it ends, which
/// takes away what it still serves.
const CLEAR_WITHIN: Duration = Duration::from_secs(15);
/// How long the helper looks whether the value comes back after clearing, or
/// for an answer if the clipboard cannot be read.
const LOOK_AGAIN_FOR: Duration = Duration::from_secs(1);
/// How often the helper looks at the clock.
const TICK: Duration = Duration::from_secs(1);
/// What the helper answers when the clipboard has the secret.
const READY: &[u8] = b"+";

/// Puts `secret` on the clipboard, marked for clipboard managers as not to be
/// kept, to be cleared after `timeout` if it is still there.
///
/// # Errors
/// [`CliError::NoClipboard`] if there is no clipboard or it does not answer;
/// [`CliError::Io`] if the helper cannot be started.
pub fn copy_with_autoclear(secret: &Zeroizing<String>, timeout: Duration) -> Result<(), CliError> {
    hand_over(helper(timeout), secret, SET_WITHIN)
}

/// The command that serves the clipboard for `timeout`. It gets the secret on
/// standard input, never as an argument or in the environment.
///
/// It is this very program, even if its file was replaced or deleted since it
/// was started. The path of that file, as Linux gives it, could by then be the
/// name of another program.
fn helper(timeout: Duration) -> Command {
    let mut command = Command::new("/proc/self/exe");
    command
        .arg0("mpass")
        .arg(SERVE)
        .arg(timeout.as_secs().to_string())
        // Not to keep a directory in use that has nothing to do with it.
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // It outlives the command; nobody expects its messages.
        .stderr(Stdio::null());
    command
}

fn cannot_start(error: &io::Error) -> CliError {
    CliError::Io(format!(
        "cannot start the helper for the clipboard: {}",
        error.kind()
    ))
}

/// Starts the helper, gives it the secret and waits for its answer, but no
/// longer than `patience`. A helper that fails does not live on.
fn hand_over(mut command: Command, secret: &str, patience: Duration) -> Result<(), CliError> {
    let mut child = command.spawn().map_err(|error| cannot_start(&error))?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let ready = thread::scope(|scope| {
        // A thread of its own, as a helper that does not read would block it.
        // Killing that helper ends it. The pipe is closed at the end.
        scope.spawn(move || stdin.map(|mut pipe| pipe.write_all(secret.as_bytes())));
        let ready = stdout.is_some_and(|pipe| is_ready(&pipe, patience));
        if !ready {
            let _ = child.kill();
        }
        ready
    });
    if ready {
        return Ok(());
    }
    let _ = child.wait();
    Err(CliError::NoClipboard)
}

/// Whether [`READY`] comes. False once the other end is closed, as when the
/// helper dies, or `patience` is over.
fn is_ready(pipe: impl AsFd, patience: Duration) -> bool {
    let start = Instant::now();
    loop {
        let left = patience.saturating_sub(start.elapsed());
        let Ok(limit) = Timespec::try_from(left) else {
            return false;
        };
        match poll(&mut [PollFd::new(&pipe, PollFlags::IN)], Some(&limit)) {
            Err(Errno::INTR) => {}
            Ok(1..) => {
                let mut answer = [0; READY.len()];
                let read = retry_on_intr(|| rustix::io::read(&pipe, &mut answer));
                return read == Ok(READY.len()) && answer == READY;
            }
            _ => return false,
        }
    }
}

/// `mpass __clip-serve`: reads the secret from standard input, puts it on the
/// clipboard, says so on standard output, and clears it after `seconds`, all
/// without a terminal.
///
/// # Errors
/// [`CliError::Harden`] before anything is read; [`CliError::NoClipboard`];
/// [`CliError::Io`]. After an error the clipboard does not have the secret.
pub fn serve(seconds: u32) -> Result<(), CliError> {
    // A session of its own: closing the terminal, and Ctrl-C there, no longer
    // reach it.
    setsid().map_err(|_| CliError::Harden("cannot leave the terminal"))?;
    // `main` did this too, but here it must be certain: this is a new program,
    // so nothing is left of the protection of the one that started it.
    harden_process()?;
    let secret = read_all(io::stdin())?;

    // On a thread, because a call to a display server that hangs cannot be
    // ended in another way. Returning from `main` ends the thread, and with it
    // the only source of the clipboard's content.
    let seconds = Duration::from_secs(seconds.into());
    let (done, result) = channel();
    thread::spawn(move || {
        let _ = done.send(serve_text(&secret, seconds));
    });
    result
        .recv_timeout(SET_WITHIN + seconds + CLEAR_WITHIN)
        .unwrap_or(Err(CliError::NoClipboard))
}

fn serve_text(secret: &[u8], time: Duration) -> Result<(), CliError> {
    let secret = match std::str::from_utf8(secret) {
        Ok(secret) if !secret.is_empty() => secret,
        _ => return Err(CliError::Usage("nothing to copy".to_owned())),
    };
    let mut clipboard = Clipboard::new().map_err(|_| CliError::NoClipboard)?;
    set(&mut clipboard, secret)?;
    confirm()?;
    sleep(time);
    clear(&mut clipboard, secret);
    Ok(())
}

/// The clipboard, as far as it is needed here.
trait Board {
    fn put(&mut self, secret: &str) -> Result<(), arboard::Error>;
    fn read(&mut self) -> Result<Zeroizing<String>, arboard::Error>;
    fn wipe(&mut self) -> Result<(), arboard::Error>;
}

impl Board for Clipboard {
    fn put(&mut self, secret: &str) -> Result<(), arboard::Error> {
        self.set().exclude_from_history().text(secret)
    }

    fn read(&mut self) -> Result<Zeroizing<String>, arboard::Error> {
        // It may be another secret by now.
        self.get_text().map(Zeroizing::new)
    }

    fn wipe(&mut self) -> Result<(), arboard::Error> {
        self.clear()
    }
}

/// Puts `secret` on the clipboard and waits until it can be found there.
fn set(board: &mut impl Board, secret: &str) -> Result<(), CliError> {
    // The reasons, which may name anything, are of no use to the user.
    board.put(secret).map_err(|_| CliError::NoClipboard)?;
    let start = Instant::now();
    // On Wayland it is set by another thread, a moment later.
    while !board.read().is_ok_and(|text| *text == secret) {
        if start.elapsed() > FOUND_WITHIN {
            return Err(CliError::NoClipboard);
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// Clears the clipboard if it holds `secret`, whoever serves it: a clipboard
/// manager may have taken it over. Such a program may also put it back, so this
/// looks again for a while, and clears it a second time, but not for ever.
fn clear(board: &mut impl Board, secret: &str) {
    let mut start = Instant::now();
    let mut cleared = 0;
    while start.elapsed() < LOOK_AGAIN_FOR {
        match board.read() {
            Ok(text) if *text == secret => {
                if cleared == 2 {
                    return;
                }
                if board.wipe().is_ok() {
                    cleared += 1;
                    start = Instant::now();
                }
            }
            // Something newer.
            Ok(_) => return,
            // Empty, or not to be read just now: `arboard` does not always
            // tell these apart.
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Tells the program that started this one that the clipboard is set, and lets
/// go of the pipe to it.
///
/// # Errors
/// [`CliError::Io`] if that program is gone, as after Ctrl-C: then nobody was
/// told that anything was copied.
#[expect(clippy::disallowed_methods, reason = "no text for the user")]
fn confirm() -> Result<(), CliError> {
    let failed = |error: Errno| CliError::Io(io::Error::from(error).kind().to_string());
    let nowhere = OpenOptions::new().write(true).open("/dev/null");
    let nowhere = nowhere.map_err(|error| CliError::Io(error.kind().to_string()))?;
    retry_on_intr(|| rustix::io::write(io::stdout(), READY)).map_err(failed)?;
    dup2_stdout(&nowhere).map_err(failed)
}

/// Sleeps for `time`. Time that the computer spends suspended counts, so that a
/// secret is not still there long after it wakes up.
fn sleep(time: Duration) {
    // Since the computer was started.
    let now = || Duration::try_from(clock_gettime(ClockId::Boottime)).unwrap_or_default();
    let start = now();
    loop {
        let left = time.saturating_sub(now().saturating_sub(start));
        if left.is_zero() {
            return;
        }
        // The clock behind this stops during suspension.
        thread::sleep(left.min(TICK));
    }
}

/// Reads up to the end. Past the buffer of the standard library, and without
/// leaving copies in buffers that were too small.
fn read_all(input: impl AsFd) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut buf = Zeroizing::new(vec![0; 256]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            let mut larger = Zeroizing::new(vec![0; 2 * len]);
            larger[..len].copy_from_slice(&buf);
            buf = larger;
        }
        match retry_on_intr(|| rustix::io::read(&input, &mut buf[len..])) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) => {
                let kind = io::Error::from(error).kind();
                return Err(CliError::Io(kind.to_string()));
            }
        }
    }
    // Shortens it in place.
    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use std::process::Output;

    use super::*;
    use crate::test_child;

    const SECRET: &str = "pw-SECRET";

    /// Other users can see the arguments, and other programs of the user the
    /// environment.
    #[test]
    fn clip_serve_reads_secret_from_stdin_not_args() {
        let command = helper(CLEAR_AFTER);
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args, ["__clip-serve", "30"]);
        // Nothing is added to the environment.
        assert_eq!(command.get_envs().count(), 0);

        // And the secret arrives, whole, where it should.
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("got");
        // More than a pipe holds.
        let secret = SECRET.repeat(100_000);
        let mut fake = script(r#"tr '\0' ' ' < /proc/$$/cmdline; env; cat > "$1"; echo +"#);
        fake.arg(&file);
        let Output { stdout, .. } = fake.stdin(Stdio::null()).output().unwrap();
        assert!(!String::from_utf8_lossy(&stdout).contains(SECRET));
        let mut fake = script(r#"cat > "$1"; echo +"#);
        fake.arg(&file);
        hand_over(fake, &secret, SET_WITHIN).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap() == secret);
    }

    /// A shell script in the place of the helper.
    fn script(script: &str) -> Command {
        let mut command = Command::new("sh");
        command
            .args(["-c", script, "sh"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        command
    }

    #[test]
    fn a_helper_that_fails_is_noticed_at_once() {
        // More than a pipe holds, too.
        for secret in [SECRET, &SECRET.repeat(100_000)] {
            for fails in ["exit 0", "exit 1", "kill -9 $$", "cat > /dev/null; echo no"] {
                let start = Instant::now();
                let result = hand_over(script(fails), secret, Duration::from_secs(60));
                assert_eq!(result, Err(CliError::NoClipboard), "{fails}");
                assert!(start.elapsed() < Duration::from_secs(30), "{fails}");
            }
        }
        let missing = hand_over(Command::new("/none"), SECRET, SET_WITHIN);
        let error = missing.unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(!error.to_string().contains(SECRET));
    }

    /// Whether it reads the secret or not.
    #[test]
    fn a_helper_that_hangs_is_stopped() {
        for hangs in ["exec sleep 1000", "cat > /dev/null; exec sleep 1000"] {
            let start = Instant::now();
            let secret = SECRET.repeat(100_000);
            let result = hand_over(script(hangs), &secret, Duration::from_millis(200));
            assert_eq!(result, Err(CliError::NoClipboard));
            assert!(start.elapsed() < Duration::from_secs(60), "{hangs}");
        }
    }

    #[test]
    fn secret_of_any_length_is_read_whole() {
        for len in [0, 1, 255, 256, 257, 5000, 100_000] {
            let (read, mut write) = std::io::pipe().unwrap();
            let text = "x".repeat(len);
            let copy = text.clone();
            let writer = thread::spawn(move || write.write_all(copy.as_bytes()).unwrap());
            assert!(*read_all(&read).unwrap() == text.into_bytes(), "{len}");
            writer.join().unwrap();
        }
    }

    /// Although nothing else of that user may look at `/proc/<pid>/exe` then.
    #[test]
    fn a_protected_process_can_start_the_helper_without_being_root() {
        let name = "clipboard::tests::a_protected_process_can_start_the_helper_without_being_root";
        if test_child::is_child() {
            assert!(!rustix::process::geteuid().is_root());
            harden_process().unwrap();
            // The program is this one, which takes the arguments for the names
            // of tests.
            let output = helper(CLEAR_AFTER).output().unwrap();
            let shown = String::from_utf8(output.stdout).unwrap();
            assert!(shown.contains("running 0 tests"), "{shown}");
            return;
        }
        test_child::run_unprivileged(name);
    }

    /// Gives the answers of `reads` in turn, and then the last one for ever.
    struct Fake {
        reads: Vec<Result<&'static str, arboard::Error>>,
        /// How often it was read, and cleared.
        read: usize,
        cleared: usize,
    }

    impl Fake {
        fn new(reads: Vec<Result<&'static str, arboard::Error>>) -> Self {
            Self {
                reads,
                read: 0,
                cleared: 0,
            }
        }
    }

    impl Board for Fake {
        fn put(&mut self, _: &str) -> Result<(), arboard::Error> {
            Ok(())
        }

        fn read(&mut self) -> Result<Zeroizing<String>, arboard::Error> {
            self.read += 1;
            let answer = if self.reads.len() > 1 {
                self.reads.remove(0)
            } else {
                match &self.reads[0] {
                    Ok(text) => Ok(*text),
                    Err(_) => Err(EMPTY),
                }
            };
            answer.map(|text| Zeroizing::new(text.to_owned()))
        }

        fn wipe(&mut self) -> Result<(), arboard::Error> {
            self.cleared += 1;
            Ok(())
        }
    }

    const EMPTY: arboard::Error = arboard::Error::ContentNotAvailable;
    const BUSY: arboard::Error = arboard::Error::ClipboardOccupied;

    #[test]
    fn set_waits_until_the_clipboard_has_the_value() {
        let mut board = Fake::new(vec![Err(EMPTY), Ok("older"), Err(BUSY), Ok(SECRET)]);
        set(&mut board, SECRET).unwrap();
        assert_eq!(board.read, 4);
        // It never comes.
        let mut board = Fake::new(vec![Ok("older")]);
        assert_eq!(set(&mut board, SECRET), Err(CliError::NoClipboard));
    }

    #[test]
    fn clearing_looks_again() {
        for (reads, cleared) in [
            (vec![Ok(SECRET), Err(EMPTY)], 1),
            // Put back by a clipboard manager, once or always.
            (vec![Ok(SECRET), Err(EMPTY), Ok(SECRET), Err(EMPTY)], 2),
            (vec![Ok(SECRET)], 2),
            // A read that fails says nothing.
            (vec![Err(BUSY), Err(BUSY), Ok(SECRET), Err(EMPTY)], 1),
            // Something newer is left alone, then or later.
            (vec![Ok("newer")], 0),
            (vec![Ok(SECRET), Ok("newer"), Ok(SECRET)], 1),
            (vec![Err(EMPTY)], 0),
        ] {
            let case = format!("{reads:?}");
            let mut board = Fake::new(reads);
            let start = Instant::now();
            clear(&mut board, SECRET);
            assert_eq!(board.cleared, cleared, "{case}");
            assert!(start.elapsed() < CLEAR_WITHIN, "{case}");
        }
    }
}
